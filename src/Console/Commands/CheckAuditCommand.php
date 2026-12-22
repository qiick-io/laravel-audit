<?php

declare(strict_types=1);

namespace Qiick\Audit\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\ActivityHashService;
use Qiick\Audit\Services\AuditConfigService;
use Qiick\Audit\Services\RetentionPurgeService;
use RuntimeException;
use Throwable;

/**
 * The deploy check (fleet convention F2). The boot checks already stop a
 * misconfigured model or production switch; this command covers what
 * only fails later: the activity_log table as it really is, and the signing
 * material the chain needs. It also checks the configured retention floors,
 * purge time and lock store. The table check covers the columns the package
 * writes, purges, erases or chains by under the configured morph names, their
 * widths, the indexes the package queries by, and every stored hash format.
 *
 * @internal The command name `audit:check` is the public surface, not the class.
 */
final class CheckAuditCommand extends Command
{
    private const string BETA_SCHEMA_FIX = 'For a disposable beta database, run php artisan migrate:fresh --seed. See UPGRADING.md#from-010-beta2-to-100-rc1.';

    private const LOCK_PROBE_SECONDS = 10;

    protected $signature = 'audit:check {--quick : Skip scanning stored hash formats}';

    protected $description = 'Check the audit package for deployment';

    public function handle(ConfigRepository $config): int
    {
        try {
            RetentionPurgeService::fromConfig($config);
            $hashes = ActivityHashService::fromConfig($config);
            AuditConfigService::pruneTime($config);
            $activity = Activity::newConfiguredModel();
            $subjectIdColumn = Activity::idColumn('subject_id');
            $causerIdColumn = Activity::idColumn('causer_id');
        } catch (InvalidArgumentException $invalidConfiguration) {
            $this->error($invalidConfiguration->getMessage());

            return self::FAILURE;
        }

        try {
            // Give each check its own key so it can run alongside a purge or another deploy check.
            $lock = RetentionPurgeService::retentionLock('qiick:audit:retention-check:'.Str::uuid(), self::LOCK_PROBE_SECONDS);

            if (! $lock->get() || ! $lock->release()) {
                throw new RuntimeException('Could not acquire and release the audit retention lock probe.');
            }
        } catch (Throwable $lockFailure) {
            if ($lockFailure instanceof InvalidArgumentException) {
                $this->error($lockFailure->getMessage());
            } else {
                report($lockFailure);
                $this->error('The audit retention lock store is not ready. Check the backend connection and cache.default (usually CACHE_STORE).');
            }

            return self::FAILURE;
        }

        $table = $activity->getTable();
        $schema = Schema::connection($activity->getConnectionName());
        $minimumWidths = [
            $subjectIdColumn => Activity::MORPH_ID_LENGTH, $causerIdColumn => Activity::MORPH_ID_LENGTH, 'request_id' => 128, 'trace_id' => 32,
            'content_hash' => 255, 'previous_hash' => 255, 'personal_digest' => 255, 'chain_key' => 64, 'personal_salt' => 64,
            'subject_morph_uuid' => 36, 'causer_morph_uuid' => 36, 'api_key_id' => 36, 'api_key_created_by' => 36,
            'chain_partition' => 64,
        ];
        // Every column the package writes, reads, prunes, erases or chains by (docs/reference-schema.md).
        $requiredColumns = [
            'id', 'public_id', 'log_name', 'description', 'event',
            'subject_type', $subjectIdColumn, 'causer_type', $causerIdColumn,
            'actor_principal_public_id', 'owner_principal_public_id', 'organisation_id',
            'attribute_changes', 'properties', 'schema_version', 'request_id', 'trace_id',
            'content_hash', 'previous_hash', 'chain_key', 'personal_digest', 'personal_salt', 'batch_uuid',
            'retain_until', 'anonymised_at', 'created_at', 'updated_at',
            'chain_position', 'chain_partition', 'previous_created_at', 'is_erasure_record',
            'subject_morph_uuid', 'causer_morph_uuid', 'api_key_id', 'api_key_created_by',
        ];

        // An unreachable database throws, which also fails the deploy.
        if (! $schema->hasColumns($table, $requiredColumns)) {
            $this->error("The {$table} table is missing or lacks the columns ".implode(', ', $requiredColumns).'.');
            $this->error(self::BETA_SCHEMA_FIX);

            return self::FAILURE;
        }

        $isQuick = $this->option('quick') === true;
        $columns = $schema->getColumns($table);
        $columnsByName = array_column($columns, null, 'name');
        $chainPartition = $columnsByName['chain_partition']['generation'] ?? null;
        $positionType = $columnsByName['chain_position']['type_name'] ?? null;
        // SQLite's INTEGER is 64-bit, while PostgreSQL names BIGINT int8 in catalogues.
        $hasIntegerPositions = in_array($positionType, ['integer', 'bigint', 'int8'], true);
        $problems = [
            ...($hasIntegerPositions ? [] : ['needs a 64-bit integer chain_position']),
            ...($chainPartition === null ? ['needs a generated chain_partition for unique seal positions'] : []),
            ...$this->columnProblems($columns, $minimumWidths, [$subjectIdColumn, $causerIdColumn]),
            ...$this->missingIndexes($schema->getIndexes($table), $subjectIdColumn, $causerIdColumn),
            ...($isQuick ? [] : $this->unknownHashFormats($activity, $hashes)),
        ];

        foreach ($problems as $problem) {
            $this->error("The {$table} table {$problem}.");
        }

        if ($problems !== []) {
            $this->error(self::BETA_SCHEMA_FIX);

            return self::FAILURE;
        }

        $this->info($isQuick
            ? 'Audit configuration, table schema and retention lock are ready.'
            : 'Audit configuration and table are ready.');

        return self::SUCCESS;
    }

    /**
     * The same morph column must accept integer, UUID and ULID keys as
     * strings. Laravel reports a bigint as int8 on PostgreSQL and integer
     * on SQLite. Width checks also cover the other columns the package writes.
     *
     * @param  list<array{name: string, type: string, type_name: string}>  $columns
     * @param  array<string, int>  $minimumWidths
     * @param  list<string>  $morphIdColumns
     * @return list<string>
     */
    private function columnProblems(array $columns, array $minimumWidths, array $morphIdColumns): array
    {
        $problems = [];

        foreach ($columns as ['name' => $name, 'type' => $type, 'type_name' => $typeName]) {
            if (! isset($minimumWidths[$name])) {
                continue;
            }

            if (in_array($name, $morphIdColumns, true) && preg_match('/\A(?:tinyint|smallint|mediumint|bigint|integer|int[248]?)\z/', $typeName) === 1) {
                $problems[] = "has {$type} for {$name}. The morph ID {$name} must use a string column of at least {$minimumWidths[$name]} characters";
            } elseif (preg_match('/\((\d+)\)/', $type, $width) === 1 && $width[1] < $minimumWidths[$name]) {
                $problems[] = "stores {$name} in {$type}, narrower than the {$minimumWidths[$name]} characters the package writes";
            }
        }

        return $problems;
    }

    /**
     * The indexes the package queries by: each must exist with these leading
     * columns, or tenant pages, prune, erasure and the chain scan the table.
     *
     * @param  list<array{columns: list<string>, unique: bool}>  $indexes
     * @return list<string>
     */
    private function missingIndexes(array $indexes, string $subjectIdColumn, string $causerIdColumn): array
    {
        $requiredIndexes = [
            ['public_id'], ['subject_type', $subjectIdColumn], ['causer_type', $causerIdColumn],
            ['organisation_id', 'created_at'], ['log_name', 'created_at'], ['created_at'], ['request_id'],
            ['content_hash'], ['previous_hash'], ['chain_key', 'id'],
            ['actor_principal_public_id'], ['owner_principal_public_id'], ['retain_until'], ['anonymised_at'],
            ['subject_morph_uuid'], ['causer_morph_uuid'], ['api_key_id'], ['api_key_created_by'],
            ['schema_version', 'id'], ['is_erasure_record'], ['chain_partition', 'chain_position'],
        ];
        $problems = [];

        foreach ($requiredIndexes as $requiredColumns) {
            $shouldBeUnique = in_array($requiredColumns, [['public_id'], ['chain_partition', 'chain_position']], true);
            $isIndexed = false;

            foreach ($indexes as $index) {
                $isIndexed = $isIndexed || ($shouldBeUnique
                    ? $index['unique'] && $index['columns'] === $requiredColumns
                    : array_slice($index['columns'], 0, count($requiredColumns)) === $requiredColumns);
            }

            if (! $isIndexed) {
                $problems[] = 'has no '.($shouldBeUnique ? 'unique ' : '').'index on ('.implode(', ', $requiredColumns).')';
            }
        }

        return $problems;
    }

    /**
     * A stored hash this release cannot recompute would fail audit:verify
     * forever: the deploy stops before such a release goes live.
     *
     * @return list<string>
     */
    private function unknownHashFormats(Activity $activity, ActivityHashService $hashes): array
    {
        $problems = [];

        foreach (['content_hash', 'previous_hash', 'personal_digest'] as $column) {
            $query = $activity->getConnection()->table($activity->getTable())->whereNotNull($column);

            foreach ($hashes->storedHashPatterns() as $pattern) {
                $query->whereNotLike($column, $pattern, caseSensitive: true);
            }

            if ($query->exists()) {
                $problems[] = "holds a {$column} in a format this release does not know";
            }
        }

        return $problems;
    }
}
