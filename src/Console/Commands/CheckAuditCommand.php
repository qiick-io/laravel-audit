<?php

declare(strict_types=1);

namespace Qiick\Audit\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Support\Facades\Schema;
use InvalidArgumentException;
use Qiick\Audit\Enums\ActivityHashFormatEnum;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\RetentionPurgeService;

/**
 * The deploy check (fleet convention F2). The boot checks already stop a
 * misconfigured model, timezone or production switch; this command covers what
 * only fails later: the retention floors (first purge), the purge time when
 * the package schedules the purge (first `schedule:run`), and the activity_log
 * table as it really is: every column the package writes, purges, erases or
 * chains by under the configured morph names, their widths, the indexes the
 * package queries by, and the format of every stored hash (first logged
 * write, first prune, first audit:verify).
 *
 * @internal The command name `audit:check` is the public surface, not the class.
 */
final class CheckAuditCommand extends Command
{
    private const string BETA_SCHEMA_FIX = 'For a disposable beta database, run php artisan migrate:fresh --seed. See UPGRADING.md#upgrading-from-a-beta.';

    protected $signature = 'audit:check';

    protected $description = 'Check the audit package for deployment';

    public function handle(ConfigRepository $config): int
    {
        try {
            RetentionPurgeService::fromConfig($config);
            // Resolving the schedule runs the provider's purge time check.
            $this->laravel->make(Schedule::class);
            $activity = Activity::newConfiguredModel();
            $subjectIdColumn = Activity::idColumn('subject_id');
            $causerIdColumn = Activity::idColumn('causer_id');
        } catch (InvalidArgumentException $invalidConfiguration) {
            $this->error($invalidConfiguration->getMessage());

            return self::FAILURE;
        }

        $table = $activity->getTable();
        $schema = Schema::connection($activity->getConnectionName());
        $minimumWidths = [
            $subjectIdColumn => 64, $causerIdColumn => 64, 'request_id' => 128, 'trace_id' => 32,
            'content_hash' => 160, 'previous_hash' => 160, 'personal_digest' => 160, 'chain_key' => 64, 'personal_salt' => 32,
        ];
        // Every column the package writes, reads, prunes, erases or chains by (docs/reference-schema.md).
        $requiredColumns = [
            'id', 'public_id', 'log_name', 'description', 'event',
            'subject_type', $subjectIdColumn, 'causer_type', $causerIdColumn,
            'actor_principal_public_id', 'owner_principal_public_id', 'organisation_id',
            'attribute_changes', 'properties', 'schema_version', 'request_id', 'trace_id',
            'content_hash', 'previous_hash', 'chain_key', 'personal_digest', 'personal_salt', 'batch_uuid',
            'retain_until', 'anonymised_at', 'created_at', 'updated_at',
        ];

        // An unreachable database throws, which also fails the deploy.
        if (! $schema->hasColumns($table, $requiredColumns)) {
            $this->error("The {$table} table is missing or lacks the columns ".implode(', ', $requiredColumns).'.');
            $this->error(self::BETA_SCHEMA_FIX);

            return self::FAILURE;
        }

        $problems = [
            ...$this->narrowColumns($schema->getColumns($table), $minimumWidths),
            ...$this->missingIndexes($schema->getIndexes($table), $subjectIdColumn, $causerIdColumn),
            ...$this->unknownHashFormats($activity),
        ];

        foreach ($problems as $problem) {
            $this->error("The {$table} table {$problem}.");
        }

        if ($problems !== []) {
            $this->error(self::BETA_SCHEMA_FIX);

            return self::FAILURE;
        }

        $this->info('Audit configuration and table are ready.');

        return self::SUCCESS;
    }

    /**
     * A column narrower than the package writes fails on the first long
     * value. SQLite declares no width and stores any length.
     *
     * @param  list<array{name: string, type: string}>  $columns
     * @param  array<string, int>  $minimumWidths
     * @return list<string>
     */
    private function narrowColumns(array $columns, array $minimumWidths): array
    {
        $problems = [];

        foreach ($columns as ['name' => $name, 'type' => $type]) {
            if (! isset($minimumWidths[$name])) {
                continue;
            }

            if (preg_match('/\((\d+)\)/', $type, $width) === 1 && $width[1] < $minimumWidths[$name]) {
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
            ['actor_principal_public_id'], ['owner_principal_public_id'], ['retain_until'],
        ];
        $problems = [];

        foreach ($requiredIndexes as $requiredColumns) {
            $isIndexed = false;

            foreach ($indexes as $index) {
                $isUniqueWhereRequired = $requiredColumns !== ['public_id'] || $index['unique'];
                $isIndexed = $isIndexed || (array_slice($index['columns'], 0, count($requiredColumns)) === $requiredColumns && $isUniqueWhereRequired);
            }

            if (! $isIndexed) {
                $problems[] = 'has no '.($requiredColumns === ['public_id'] ? 'unique ' : '').'index on ('.implode(', ', $requiredColumns).')';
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
    private function unknownHashFormats(Activity $activity): array
    {
        $problems = [];

        foreach (['content_hash', 'previous_hash', 'personal_digest'] as $column) {
            $query = $activity->getConnection()->table($activity->getTable())->whereNotNull($column);

            foreach (ActivityHashFormatEnum::cases() as $format) {
                $query->where($column, 'not like', $format->value.':%');
            }

            if ($query->exists()) {
                $problems[] = "holds a {$column} in a format this release does not know";
            }
        }

        return $problems;
    }
}
