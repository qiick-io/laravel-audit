<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use InvalidArgumentException;
use Qiick\Audit\Models\Activity;

/**
 * Deletes activity rows past their retention floor, a privacy obligation the
 * maintainer set on 2026-11-23: rows outside the security logs after
 * `audit.retention_days` and rows of the security logs
 * (`audit.security_log_names`) after `audit.security_retention_days`.
 *
 * Every deleting path goes through here (`audit:prune` and Spatie's
 * activitylog:clean through the package's clean action), so a caller asking
 * for a shorter age cannot purge below a floor. Each pass deletes in chunks
 * of `audit.prune.chunk_size` ids, read first because MySQL refuses a DELETE
 * whose subquery reads the same table. Two purges may overlap (the scheduler
 * prevents it, a manual run may not): every delete is idempotent and checks
 * the cutoff again, so the floors hold either way.
 *
 * A legal hold (`retain_until`, UTC) only lengthens retention: a held row
 * stays until the hold has passed and its floor has passed. Both the read
 * and the delete check the hold, so a hold set during a purge is honoured.
 *
 * @internal
 */
final readonly class RetentionPurgeService
{
    private function __construct(
        public int $retentionDays,
        public int $securityRetentionDays,
        /** @var non-empty-list<string> lower-cased */
        public array $securityLogNames,
        private int $chunkSize,
    ) {}

    /**
     * A misconfigured floor would purge early or never, so it fails before
     * anything is deleted.
     */
    public static function fromConfig(ConfigRepository $config): self
    {
        $retentionDays = self::positiveInteger($config->get('audit.retention_days'), 'audit.retention_days must be a positive number of days.');
        $securityRetentionDays = self::positiveInteger($config->get('audit.security_retention_days'), 'audit.security_retention_days must be a positive number of days.');
        $chunkSize = self::positiveInteger($config->get('audit.prune.chunk_size'), 'audit.prune.chunk_size must be a positive integer.');
        $securityLogNames = self::logNames($config->get('audit.security_log_names'));

        if ($securityRetentionDays < $retentionDays) {
            throw new InvalidArgumentException('audit.security_retention_days must not be shorter than audit.retention_days.');
        }

        return new self($retentionDays, $securityRetentionDays, $securityLogNames, $chunkSize);
    }

    /**
     * A log name as the package stores it: trimmed and lower-cased, so `Auth`
     * and `auth` are one log on every engine.
     */
    public static function normaliseLogName(string $logName): string
    {
        return strtolower(trim($logName));
    }

    /**
     * @return non-empty-list<string>
     */
    private static function logNames(mixed $configuredNames): array
    {
        $message = 'audit.security_log_names must be a non-empty list of log names.';

        if (! is_array($configuredNames) || $configuredNames === []) {
            throw new InvalidArgumentException($message);
        }

        $logNames = [];

        foreach ($configuredNames as $configuredName) {
            if (! is_string($configuredName) || self::normaliseLogName($configuredName) === '') {
                throw new InvalidArgumentException($message);
            }

            $logNames[] = self::normaliseLogName($configuredName);
        }

        return $logNames;
    }

    /**
     * @param  int  $minimumAgeInDays  a caller's own cutoff, never below the floors
     * @param  string|null  $onlyLogName  restrict the purge to one log (any case)
     * @param  bool  $isDryRun  count the rows without deleting them
     * @return array{general: int, security: int} the rows deleted or previewed by each pass
     */
    public function purge(int $minimumAgeInDays, ?string $onlyLogName = null, bool $isDryRun = false): array
    {
        $now = Carbon::now('UTC');
        $deletedRows = ['general' => 0, 'security' => 0];

        $onlyLogName = $onlyLogName === null ? null : self::normaliseLogName($onlyLogName);
        $isSecurityLog = in_array($onlyLogName, $this->securityLogNames, true);

        if (! $isSecurityLog) {
            $deletedRows['general'] = $this->deleteOlderThan(
                fn (Builder $query) => $onlyLogName === null
                    ? $query->where(fn (Builder $logQuery) => $logQuery->whereNull('log_name')->orWhereNotIn('log_name', $this->securityLogNames))
                    : $query->where('log_name', $onlyLogName),
                $now->copy()->subDays(max($minimumAgeInDays, $this->retentionDays)),
                $now,
                $isDryRun,
            );
        }

        if ($onlyLogName === null || $isSecurityLog) {
            $deletedRows['security'] = $this->deleteOlderThan(
                fn (Builder $query) => $query->whereIn('log_name', $onlyLogName === null ? $this->securityLogNames : [$onlyLogName]),
                $now->copy()->subDays(max($minimumAgeInDays, $this->securityRetentionDays)),
                $now,
                $isDryRun,
            );
        }

        return $deletedRows;
    }

    /**
     * @param  callable(Builder): mixed  $scopeToLogs
     */
    private function deleteOlderThan(callable $scopeToLogs, Carbon $cutoff, Carbon $now, bool $isDryRun): int
    {
        $activityModel = Activity::newConfiguredModel();
        $connection = $activityModel->getConnection();
        $table = $activityModel->getTable();
        $storedCutoff = $activityModel->fromDateTime($cutoff);
        $storedNow = $activityModel->fromDateTime($now);
        $scopeToPastHolds = fn (Builder $holdQuery) => $holdQuery->whereNull('retain_until')->orWhere('retain_until', '<=', $storedNow);
        $deletedRows = 0;
        $lastId = null;

        do {
            // From the writer: a lagging read replica could keep returning rows
            // already deleted. Starting after the last id also stops a repeatable
            // read snapshot from re-reading rows another session deleted.
            $query = $connection->table($table)->useWritePdo()->where('created_at', '<', $storedCutoff)->where('is_erasure_record', false)->where($scopeToPastHolds);
            $scopeToLogs($query);
            $ids = $query->when($lastId !== null, fn (Builder $chunkQuery) => $chunkQuery->where('id', '>', $lastId))
                ->orderBy('id')->limit($this->chunkSize)->pluck('id')->all();

            if ($ids !== []) {
                $lastId = end($ids);

                if ($isDryRun) {
                    $deletedRows += count($ids);
                } else {
                    // The cutoff is checked again in the delete itself, so a row
                    // that stopped being past its floor since the ids were read
                    // stays.
                    $deletedRows += $connection->table($table)
                        ->whereIn('id', $ids)
                        ->where('created_at', '<', $storedCutoff)
                        ->where('is_erasure_record', false)
                        ->where($scopeToPastHolds)
                        ->delete();
                }
            }
        } while (count($ids) === $this->chunkSize);

        return $deletedRows;
    }

    private static function positiveInteger(mixed $value, string $message): int
    {
        if (! is_int($value) || $value < 1) {
            throw new InvalidArgumentException($message);
        }

        return $value;
    }
}
