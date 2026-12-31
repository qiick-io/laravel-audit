<?php

declare(strict_types=1);

namespace Qiick\Audit\Export;

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\QueryException;
use Illuminate\Support\LazyCollection;
use Illuminate\Support\Str;
use InvalidArgumentException;
use JsonException;
use LogicException;
use Qiick\Audit\Anonymisation\ActivityAnonymiser;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Exceptions\AuditExportException;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\AuditConfigService;
use Qiick\Audit\Services\SecretAttributeFloorService;
use RuntimeException;
use SensitiveParameter;
use stdClass;

/**
 * GDPR Art. 15 / 20 export of the one store this package holds: the activity
 * rows the fleet eraser would select for one person (fleet F37).
 *
 * The selection comes from the bound anonymiser's `ownedRowsForExport()`, the
 * same store and morph refs erasure uses, with the same credential public ids
 * and organisation scope. Which rows carry full data is the eraser's own
 * ownership decision (ActivityAnonymiser::rowOwnership()), so export and
 * erasure never disagree about whose data a row holds. A row about the person
 * (their subject ref or public id), or one they caused with no other subject,
 * carries full data. A row they caused for somebody else — as causer or
 * through their API key — or whose credential they only created is a
 * reference: its type, public id, event and time, never the other person's
 * description or values. On a full row somebody else caused, that actor's
 * request context (IP address, user agent, credential and impersonator
 * links), causer id and acting and owning principals are removed: they are
 * the actor's data. A secret
 * the person set is exported as `{"value":null,"secret":true}`: its existence
 * is visible, its value never is. Internal security material — token and key
 * hashes, replay keys and signing material — is omitted entirely. Internal
 * bigint ids do not leave the package.
 *
 * The store basis is `observed`, the conservative floor for a mixed store.
 * Each row overrides it with a scalar `basis`: `provided` when the person
 * caused or created the activity, `observed` when somebody else did. The
 * export is read-only: it writes no row, dispatches no event and changes no
 * cached state. Dates are RFC 3339 UTC.
 *
 * @api
 */
final class AuditExporter
{
    public function __construct(private readonly AuditAnonymiserContract $anonymiser) {}

    /**
     * Every column of a row that belongs to the person, in wire order.
     *
     * @return list<string>
     */
    private static function ownColumns(): array
    {
        return [
            'public_id',
            'log_name',
            'description',
            'event',
            'subject_type',
            'subject_id',
            'causer_type',
            'causer_id',
            'actor_principal_public_id',
            'owner_principal_public_id',
            'organisation_id',
            'attribute_changes',
            'properties',
            'schema_version',
            'request_id',
            'trace_id',
            'content_hash',
            'previous_hash',
            'chain_key',
            'batch_uuid',
            'retain_until',
            'anonymised_at',
            'created_at',
            'updated_at',
        ];
    }

    /**
     * The reserved properties ActivityAttributionService writes about whoever
     * made the request, plus `ip_address`, normalised. On a row about the
     * person that somebody else caused they describe that actor, so the
     * export omits them. `actor_kind` stays: it names a kind of actor, not a
     * person.
     *
     * @return list<string>
     */
    private static function actorContextKeys(): array
    {
        return [...ActivityAnonymiser::requestContextKeys(), 'apikeyid', 'apikeyprefix', 'apikeycreatedby', 'oauthclientid', 'impersonatorid'];
    }

    /**
     * The only columns of a row the person acted on for somebody else: what
     * they did, the referenced record's type and when. Free text, JSON columns
     * and morph ids are absent: a morph id can name another person.
     *
     * @return list<string>
     */
    private static function referenceColumns(): array
    {
        return [
            'public_id',
            'log_name',
            'event',
            'subject_type',
            'causer_type',
            'schema_version',
            'created_at',
        ];
    }

    /**
     * Export one person's audit rows. A product that replaces the anonymiser
     * supplies the same row selection its erasure uses; the package adds no
     * second store and no second ownership rule.
     *
     * @param  list<string>  $publicIds  principal and credential UUIDs held by the person
     * @return array{activity_log: array{basis: 'observed', rows: LazyCollection<int, array<string, scalar|null>>}}
     */
    public function export(
        #[SensitiveParameter] string $userId,
        #[SensitiveParameter] string $userPublicId,
        #[SensitiveParameter] array $publicIds = [],
        ?string $organisationId = null,
    ): array {
        $publicIds = array_map(self::uuid(...), [$userPublicId, ...$publicIds]);
        $organisationId = $organisationId === null ? null : self::uuid($organisationId);
        $tombstone = AuditConfigService::erasureTombstone(config());
        $subject = new ErasureSubjectData($this->userRefs($userId), $tombstone);

        return [
            'activity_log' => [
                'basis' => 'observed',
                // json_encode() turns a bare generator into {}, which would lose every row.
                'rows' => LazyCollection::make(fn (): \Generator => $this->exportedRows($subject, $publicIds, $organisationId)),
            ],
        ];
    }

    /**
     * Stream one exported row at a time so a large subject does not have to
     * fit in memory. `export()` wraps this generator as the lazy `rows`.
     *
     * @param  list<string>  $publicIds
     * @return \Generator<int, array<string, scalar|null>>
     */
    private function exportedRows(
        ErasureSubjectData $subject,
        array $publicIds,
        ?string $organisationId,
    ): \Generator {
        $activityModel = Activity::newConfiguredModel();
        $subjectIdColumn = Activity::idColumn('subject_id');
        $causerIdColumn = Activity::idColumn('causer_id');

        try {
            foreach ($this->anonymiser->ownedRowsForExport($activityModel, $subject, $publicIds, $organisationId) as $row) {
                yield self::exportRow(
                    $row,
                    ActivityAnonymiser::rowOwnership(
                        self::ownershipRow($row, $subjectIdColumn, $causerIdColumn),
                        $subject,
                        $publicIds,
                        $subjectIdColumn,
                        $causerIdColumn,
                    ),
                );
            }
        } catch (QueryException) {
            // Laravel includes bound values in query exceptions and their
            // messages. Do not attach the original exception to the failure.
            throw new RuntimeException('The audit export could not read its database rows.');
        }
    }

    /**
     * The columns the shared ownership rule reads, in the stored shape. A
     * product anonymiser may omit a column or return decoded JSON; a missing
     * column is null and decoded properties are encoded again, so the rule
     * sees what erasure would see.
     *
     * @param  array<array-key, mixed>  $row
     */
    private static function ownershipRow(array $row, string $subjectIdColumn, string $causerIdColumn): stdClass
    {
        $properties = $row['properties'] ?? null;

        return (object) [
            'subject_type' => $row['subject_type'] ?? null,
            $subjectIdColumn => $row[$subjectIdColumn] ?? null,
            'causer_type' => $row['causer_type'] ?? null,
            $causerIdColumn => $row[$causerIdColumn] ?? null,
            'actor_principal_public_id' => $row['actor_principal_public_id'] ?? null,
            'owner_principal_public_id' => $row['owner_principal_public_id'] ?? null,
            'properties' => match (true) {
                is_string($properties) => $properties,
                is_array($properties) => json_encode($properties) ?: null,
                default => null,
            },
        ];
    }

    /**
     * @param  array<array-key, mixed>  $row
     * @param  array{hasSubjectRef: bool, hasCauserRef: bool, hasCredential: bool, hasActingPrincipal: bool, hasCreator: bool, isOwnActivity: bool, isCauserOnly: bool}|null  $ownership
     * @return array<string, scalar|null>
     */
    private static function exportRow(array $row, ?array $ownership): array
    {
        // A row the shared rule does not attribute to the person (a product
        // anonymiser selected more widely) fails closed as a reference.
        $isOwnRow = $ownership !== null && $ownership['isOwnActivity'] && ! $ownership['isCauserOnly'];
        $isProvidedBySubject = $ownership !== null && ($ownership['hasCauserRef'] || $ownership['hasActingPrincipal'] || $ownership['hasCreator']);
        // The request context is the person's only when they made the
        // request: as causer or through their own credential.
        $isForeignActor = $ownership === null || ! ($ownership['hasCauserRef'] || $ownership['hasCredential']);
        $exported = [
            'scope' => $isOwnRow ? 'own' : 'reference',
            'basis' => $isProvidedBySubject ? 'provided' : 'observed',
        ];
        $columns = $isOwnRow ? self::ownColumns() : self::referenceColumns();

        foreach ($columns as $columnName) {
            // The wire names are fixed. A product that renamed the morph id columns stores the ids there.
            $stored = $row[match ($columnName) {
                'subject_id', 'causer_id' => Activity::idColumn($columnName),
                default => $columnName,
            }] ?? null;

            $exported[$columnName] = match ($columnName) {
                'attribute_changes' => self::redactJsonColumn($stored),
                'properties' => self::redactJsonColumn($stored, $isForeignActor ? self::actorContextKeys() : []),
                'causer_id', 'actor_principal_public_id', 'owner_principal_public_id' => $isForeignActor ? null : self::scalarValue($stored),
                'schema_version' => self::schemaVersion($stored),
                'created_at', 'updated_at', 'anonymised_at', 'retain_until' => self::utcTimestamp($stored),
                default => self::scalarValue($stored),
            };
        }

        return $exported;
    }

    /**
     * @param  list<string>  $omittedTopLevelKeys  normalised (SecretAttributeFloorService::normalise())
     */
    private static function redactJsonColumn(mixed $stored, array $omittedTopLevelKeys = []): ?string
    {
        if ($stored === null) {
            return null;
        }

        $floor = SecretAttributeFloorService::configured();
        $decoded = self::decodeJson($stored);

        if (is_array($decoded)) {
            $decoded = array_filter(
                $decoded,
                fn (int|string $key): bool => ! in_array(SecretAttributeFloorService::normalise((string) $key), $omittedTopLevelKeys, true),
                ARRAY_FILTER_USE_KEY,
            );
        }

        $safeValue = $decoded === null && $stored !== 'null' ? SecretAttributeFloorService::REDACTED : $decoded;
        $redacted = $floor->redactChanges(['value' => $safeValue], null)['value'];
        $marked = self::markSecrets($redacted, $floor);

        try {
            return json_encode($marked, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException) {
            return json_encode(SecretAttributeFloorService::REDACTED, JSON_THROW_ON_ERROR);
        }
    }

    /**
     * Internal digests and signing material belong to the security perimeter,
     * not to the person's data: F37 leaves them out of the export. A name that
     * ends in `hash`, or names a signature, HMAC, nonce, replay or signing
     * key, is such material; a user-chosen secret such as `webhook_secret` is
     * not and keeps its marker.
     */
    private static function isInternalSecurityMaterial(string $key): bool
    {
        $normalised = str_replace(['_', '-', ' ', '.'], '', strtolower($key));

        if (str_ends_with($normalised, 'hash')) {
            return true;
        }

        foreach (['signing', 'signature', 'hmac', 'digest', 'replay', 'nonce', 'privatekey'] as $part) {
            if (str_contains($normalised, $part)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Omit internal security material and replace each secret the person set
     * with a marker. The floor already redacted the value for storage; a
     * product's own redacted string is not evidence of a secret, so the key
     * name decides. This keeps a stored secret's value out of the export even
     * when a product wrote one itself.
     */
    private static function markSecrets(mixed $value, SecretAttributeFloorService $floor): mixed
    {
        if (! is_array($value)) {
            return $value;
        }

        $marked = [];

        foreach ($value as $key => $nestedValue) {
            if (is_string($key) && self::isInternalSecurityMaterial($key)) {
                continue;
            }

            if (is_string($key) && $floor->namesAFloorKey(self::keyParts($key))) {
                $marked[$key] = ['value' => null, 'secret' => true];

                continue;
            }

            $marked[$key] = self::markSecrets($nestedValue, $floor);
        }

        return $marked;
    }

    /**
     * @return list<string>
     */
    private static function keyParts(string $key): array
    {
        return explode('.', str_replace('->', '.', $key));
    }

    private static function decodeJson(mixed $stored): mixed
    {
        if (! is_string($stored)) {
            return $stored;
        }

        try {
            return json_decode($stored, true, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }
    }

    /**
     * The fleet export contract allows only scalar or null cells. A product
     * anonymiser may return a column in another shape; it fails closed as null
     * rather than leaking a nested structure the redaction never saw.
     */
    private static function scalarValue(mixed $stored): string|int|float|bool|null
    {
        return is_scalar($stored) ? $stored : null;
    }

    private static function schemaVersion(mixed $stored): int
    {
        $version = is_int($stored) || is_string($stored)
            ? filter_var($stored, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]])
            : false;

        if ($version === false) {
            throw new AuditExportException('The audit export encountered an invalid schema_version.');
        }

        return $version;
    }

    private static function utcTimestamp(mixed $stored): ?string
    {
        if (! is_string($stored) || $stored === '') {
            return null;
        }

        return CarbonImmutable::parse($stored, 'UTC')->format('Y-m-d\TH:i:s\Z');
    }

    private static function uuid(#[SensitiveParameter] mixed $value): string
    {
        if (! is_string($value) || ! Str::isUuid($value)) {
            throw new InvalidArgumentException('Export public and organisation identifiers must be UUIDs.');
        }

        return strtolower($value);
    }

    /** @return list<MorphReferenceData> */
    private function userRefs(#[SensitiveParameter] string $userId): array
    {
        $model = config('auth.providers.users.model');

        if (! is_string($model) || ! is_subclass_of($model, Model::class)) {
            throw new LogicException('Audit erasure requires an Eloquent model in auth.providers.users.model.');
        }

        if (trim($userId) === '') {
            throw new InvalidArgumentException('The erasure user key must be a non-empty string.');
        }

        // Both spellings are queried: a morph map alias and the model's class
        // name (itself the alias when no map is configured). A duplicate ref is
        // harmless, and keeping both means a product's stored morph spelling
        // cannot change what the person receives.
        return [
            new MorphReferenceData((new $model)->getMorphClass(), $userId),
            new MorphReferenceData($model, $userId),
        ];
    }
}
