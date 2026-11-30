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
 * and organisation scope. The
 * export is read-only: it writes no row, dispatches no event and changes no
 * cached state. Internal bigint ids do not leave the package. JSON columns are
 * encoded again with every secret value redacted by the same floor the logger
 * applies; the stored personal data itself is part of the person's export.
 *
 * @api
 */
final class AuditExporter
{
    public function __construct(private readonly AuditAnonymiserContract $anonymiser) {}

    /**
     * Every exported column in wire order; `id` is internal. A method keeps the
     * wire order in the same executable surface as the row mapping.
     *
     * @return list<string>
     */
    private static function exportedColumns(): array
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

        return [
            'activity_log' => [
                'basis' => 'observed',
                'rows' => array_map(self::exportRow(...), $rows),
            ],
        ];
    }

    /**
     * @param  array<array-key, mixed>  $row
     * @return array<string, mixed>
     */
    private static function exportRow(array $row): array
    {
        $exported = [];

        foreach (self::exportedColumns() as $columnName) {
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

        $decoded = self::decodeJson($stored);
        $safeValue = $decoded === null && $stored !== 'null' ? '[redacted]' : $decoded;
        $redacted = SecretAttributeFloorService::configured()->redactChanges(['value' => $safeValue], null)['value'];

        try {
            return json_encode($redacted, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException) {
            return json_encode('[redacted]', JSON_THROW_ON_ERROR);
        }
    }

    private static function decodeJson(mixed $stored): mixed
    {
        if (! is_string($stored)) {
            return $stored;
        }

        try {
            return json_decode($stored, flags: JSON_THROW_ON_ERROR);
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
