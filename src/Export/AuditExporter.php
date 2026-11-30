<?php

declare(strict_types=1);

namespace Qiick\Audit\Export;

use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\QueryException;
use Illuminate\Support\Str;
use InvalidArgumentException;
use JsonException;
use LogicException;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\SecretAttributeFloorService;
use RuntimeException;
use SensitiveParameter;

/**
 * GDPR Art. 15 / 20 export of the one store this package holds: the activity
 * rows the fleet eraser would select for one person (fleet F37).
 *
 * The selection comes from the bound anonymiser's `ownedRowsForExport()`, the
 * same store and morph refs erasure uses, with the same credential public ids
 * and organisation scope. Only a row that belongs to the person — their
 * subject ref or their credential — carries full data. A row they merely
 * caused or created for somebody else is a reference: its type, public id,
 * event and time, never the other person's description or values. A secret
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
            'organisation_id',
            'attribute_changes',
            'properties',
            'schema_version',
            'request_id',
            'trace_id',
            'content_hash',
            'previous_hash',
            'batch_uuid',
            'anonymised_at',
            'created_at',
            'updated_at',
        ];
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
     * @return array{activity_log: array{basis: string, rows: list<array<string, mixed>>}}
     */
    public function export(
        #[SensitiveParameter] string $userId,
        #[SensitiveParameter] string $userPublicId,
        #[SensitiveParameter] array $publicIds = [],
        ?string $organisationId = null,
    ): array {
        $publicIds = array_map(self::uuid(...), [$userPublicId, ...$publicIds]);
        $organisationId = $organisationId === null ? null : self::uuid($organisationId);
        $tombstone = config('audit.erasure_tombstone');

        if (! is_string($tombstone)) {
            throw new LogicException('The audit erasure tombstone must be a string.');
        }

        $subject = new ErasureSubjectData($this->userRefs($userId), $tombstone);
        $activityModel = Activity::newConfiguredModel();

        try {
            $rows = $this->anonymiser->ownedRowsForExport($activityModel, $subject, $publicIds, $organisationId);
        } catch (QueryException) {
            // Laravel includes bound values in query exceptions and their
            // messages. Do not attach the original exception to the failure.
            throw new RuntimeException('The audit export could not read its database rows.');
        }

        $refs = $subject->refs;

        return [
            'activity_log' => [
                'basis' => 'observed',
                'rows' => array_map(
                    fn (array $row): array => self::exportRow(
                        $row,
                        self::belongsToSubject($row, $refs, $publicIds),
                        self::causedBySubject($row, $refs, $publicIds),
                    ),
                    $rows,
                ),
            ],
        ];
    }

    /**
     * A row belongs to the person when they are its subject, their public id
     * is the subject, or the recorded credential is theirs. Being only the
     * causer or the credential's creator is an act for somebody else.
     *
     * @param  array<array-key, mixed>  $row
     * @param  list<MorphReferenceData>  $refs
     * @param  list<string>  $publicIds
     */
    private static function belongsToSubject(array $row, array $refs, array $publicIds): bool
    {
        return self::isSubjectIn($row, $refs, $publicIds, 'subject_type', Activity::idColumn('subject_id'), 'api_key_id');
    }

    /**
     * Data was provided by the person when they caused the activity or their
     * credential created it; an event recorded about them by somebody else is
     * observed, even when it carries values about them.
     *
     * @param  array<array-key, mixed>  $row
     * @param  list<MorphReferenceData>  $refs
     * @param  list<string>  $publicIds
     */
    private static function causedBySubject(array $row, array $refs, array $publicIds): bool
    {
        return self::isSubjectIn($row, $refs, $publicIds, 'causer_type', Activity::idColumn('causer_id'), 'api_key_created_by');
    }

    /**
     * Both ownership and provenance ask the same question of a morph side:
     * does it name the person or one of their credentials? The reserved
     * property key differs per side, so callers name it explicitly.
     *
     * @param  array<array-key, mixed>  $row
     * @param  list<MorphReferenceData>  $refs
     * @param  list<string>  $publicIds
     */
    private static function isSubjectIn(
        array $row,
        array $refs,
        array $publicIds,
        string $typeColumn,
        string $idColumn,
        string $credentialKey,
    ): bool {
        $type = $row[$typeColumn] ?? null;
        $id = $row[$idColumn] ?? null;

        foreach ($refs as $ref) {
            if ($type === $ref->type && $id === $ref->id) {
                return true;
            }
        }

        if (self::matchesPublicId($id, $publicIds)) {
            return true;
        }

        $properties = self::decodeJson($row['properties'] ?? null);

        return is_array($properties) && self::matchesPublicId($properties[$credentialKey] ?? null, $publicIds);
    }

    /**
     * @param  list<string>  $publicIds  normalised, lower-case UUIDs
     */
    private static function matchesPublicId(mixed $value, array $publicIds): bool
    {
        return is_string($value) && in_array(strtolower($value), $publicIds, true);
    }

    /**
     * @param  array<array-key, mixed>  $row
     * @return array<string, mixed>
     */
    private static function exportRow(array $row, bool $isOwnRow, bool $isProvidedBySubject): array
    {
        $exported = [
            'scope' => $isOwnRow ? 'own' : 'reference',
            'basis' => $isProvidedBySubject ? 'provided' : 'observed',
        ];
        $columns = $isOwnRow ? self::ownColumns() : self::referenceColumns();

        foreach ($columns as $columnName) {
            $exported[$columnName] = match ($columnName) {
                'attribute_changes', 'properties' => self::redactJsonColumn($row[$columnName] ?? null),
                'schema_version' => self::integerValue($row[$columnName] ?? null),
                'created_at', 'updated_at', 'anonymised_at' => self::utcTimestamp($row[$columnName] ?? null),
                default => $row[$columnName] ?? null,
            };
        }

        return $exported;
    }

    private static function redactJsonColumn(mixed $stored): ?string
    {
        if ($stored === null) {
            return null;
        }

        $floor = SecretAttributeFloorService::configured();
        $decoded = self::decodeJson($stored);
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

    private static function integerValue(mixed $stored): int
    {
        $integer = filter_var($stored, FILTER_VALIDATE_INT);

        return $integer === false ? 0 : $integer;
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
