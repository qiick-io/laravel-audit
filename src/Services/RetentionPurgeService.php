<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Closure;
use Illuminate\Cache\ArrayLock;
use Illuminate\Cache\ArrayStore;
use Illuminate\Cache\CacheManager;
use Illuminate\Cache\FailoverStore;
use Illuminate\Cache\MemoizedStore;
use Illuminate\Cache\NoLock;
use Illuminate\Cache\NullStore;
use Illuminate\Contracts\Cache\Lock;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Cache\Store;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use InvalidArgumentException;
use LogicException;
use Qiick\Audit\Data\RetentionPolicyData;
use Qiick\Audit\Data\RetentionPurgeResultData;
use Qiick\Audit\Events\RetentionCapExceededEvent;
use Qiick\Audit\Models\Activity;
use ReflectionProperty;

/**
 * Both command paths prune through the same indexed, bounded queries. Sealed
 * predecessors can only disappear past the floors that audit:verify uses to
 * recognise retention gaps. Erasure records are permanent proof.
 *
 * @internal
 *
 * @phpstan-type Candidate object{id: int|string, created_at: string, log_name: ?string}
 * @phpstan-type CapReport list<RetentionCapExceededEvent>
 */
final readonly class RetentionPurgeService
{
    private const SECURITY_RETENTION_FLOOR = 730;

    // Keep UTC DATETIME cutoffs portable and below the date library's overflow range.
    private const MAXIMUM_AGE_DAYS = 365000;

    private const DEFAULT_KEEP_LATEST = 10000;

    private const DEFAULT_MAX_ROWS_PER_RUN = 5000;

    private const DEFAULT_MAX_SECONDS_PER_RUN = 30;

    private const NANOSECONDS_PER_SECOND = 1_000_000_000;

    private const PURGE_LOCK = 'qiick:audit:retention-purge';

    private const PURGE_LOCK_SECONDS = 86400;

    private const ARRAY_LOCK_PROBLEM = 'The array cache store holds locks only within one process.';

    private const NO_LOCK_PROBLEM = 'The null cache store does not hold locks.';

    private const LOCK_STORE_GUIDANCE = 'Set cache.default (usually CACHE_STORE) to a store with shared atomic locks for audit retention.';

    private function __construct(
        public int $retentionDays,
        public int $securityRetentionDays,
        /** @var non-empty-list<string> lower-cased */
        public array $securityLogNames,
        private int $chunkSize,
        private int $maxRowsPerRun,
        private int $maxSecondsPerRun,
        private int $keepLatest,
        private ?int $defaultMaxAgeDays,
        private ?int $maxRows,
        /** @var array<string, RetentionPolicyData> */
        private array $logPolicies,
    ) {}

    /** Validate all retention settings before boot or a purge. */
    public static function fromConfig(ConfigRepository $config): self
    {
        $retentionDays = self::age($config->get('audit.retention_days'), 1, 'audit.retention_days');
        $minimumSecurityAge = max(self::SECURITY_RETENTION_FLOOR, $retentionDays);
        $securityRetentionDays = self::age($config->get('audit.security_retention_days'), $minimumSecurityAge, 'audit.security_retention_days');
        $chunkSize = self::integer($config->get('audit.prune.chunk_size'), 1, 'audit.prune.chunk_size must be a positive integer.');
        $maxRowsPerRun = self::integer($config->get('audit.prune.max_rows_per_run', self::DEFAULT_MAX_ROWS_PER_RUN), 1, 'audit.prune.max_rows_per_run must be a positive integer.');
        $maxSecondsPerRun = self::integer($config->get('audit.prune.max_seconds_per_run', self::DEFAULT_MAX_SECONDS_PER_RUN), 1, 'audit.prune.max_seconds_per_run must be a positive integer.');

        if ($maxSecondsPerRun >= self::PURGE_LOCK_SECONDS) {
            throw new InvalidArgumentException('audit.prune.max_seconds_per_run must be shorter than the retention lock lease.');
        }

        $securityLogNames = self::logNames($config->get('audit.security_log_names'));

        $settings = self::settings($config->get('audit.retention', []), 'audit.retention', ['keep_latest', 'max_age_days', 'max_rows', 'logs']);
        $settings += ['keep_latest' => self::DEFAULT_KEEP_LATEST, 'max_age_days' => null, 'max_rows' => null, 'logs' => []];
        $keepLatest = self::integer($settings['keep_latest'], 0, 'audit.retention.keep_latest must be a non-negative integer.');
        $defaultMaxAgeDays = $settings['max_age_days'] === null
            ? null
            : self::age($settings['max_age_days'], $retentionDays, 'audit.retention.max_age_days');
        $maxRows = self::rowCap($settings['max_rows'], 'audit.retention.max_rows');

        if (! is_array($settings['logs'])) {
            throw new InvalidArgumentException('audit.retention.logs must be a map of log names to policies.');
        }

        $logPolicies = [];

        foreach ($settings['logs'] as $name => $override) {
            $logName = self::normaliseLogName((string) $name);
            $configKey = "audit.retention.logs.{$name}";

            if ($logName === '' || isset($logPolicies[$logName])) {
                throw new InvalidArgumentException("{$configKey} must identify a unique, non-empty log name.");
            }

            $minimumAge = in_array($logName, $securityLogNames, true) ? $securityRetentionDays : $retentionDays;
            $values = self::settings($override, $configKey, ['keep_latest', 'max_age_days', 'max_rows']);
            $values += ['keep_latest' => $keepLatest, 'max_age_days' => max($minimumAge, $defaultMaxAgeDays ?? $minimumAge), 'max_rows' => null];
            $logPolicies[$logName] = new RetentionPolicyData(
                self::integer($values['keep_latest'], 0, "{$configKey}.keep_latest must be a non-negative integer."),
                $minimumAge,
                self::age($values['max_age_days'], $minimumAge, "{$configKey}.max_age_days"),
                self::rowCap($values['max_rows'], "{$configKey}.max_rows"),
                $maxRows,
            );
        }

        return new self($retentionDays, $securityRetentionDays, $securityLogNames, $chunkSize, $maxRowsPerRun, $maxSecondsPerRun, $keepLatest, $defaultMaxAgeDays, $maxRows, $logPolicies);
    }

    /**
     * Inspect the store and the actual lock before a purge or deploy probe
     * can acquire it.
     *
     * @throws InvalidArgumentException when the store cannot coordinate live prunes
     */
    public static function retentionLock(string $name = self::PURGE_LOCK, int $seconds = self::PURGE_LOCK_SECONDS): Lock
    {
        self::assertSharedLockStore(Cache::getStore());
        $lock = Cache::lock($name, $seconds);

        if ($lock instanceof ArrayLock) {
            throw new InvalidArgumentException(self::ARRAY_LOCK_PROBLEM.' '.self::LOCK_STORE_GUIDANCE);
        }

        if ($lock instanceof NoLock) {
            throw new InvalidArgumentException(self::NO_LOCK_PROBLEM.' '.self::LOCK_STORE_GUIDANCE);
        }

        return $lock;
    }

    /** @param list<Store> $wrappingStores */
    private static function assertSharedLockStore(Store $store, array $wrappingStores = []): void
    {
        $problem = match (true) {
            $store instanceof NullStore => self::NO_LOCK_PROBLEM,
            $store instanceof ArrayStore => self::ARRAY_LOCK_PROBLEM,
            ! is_callable([$store, 'lock']) => 'The configured cache store does not provide a lock() method.',
            in_array($store, $wrappingStores, true) => 'The configured cache stores form a cycle.',
            default => null,
        };

        if ($problem !== null) {
            throw new InvalidArgumentException($problem.' '.self::LOCK_STORE_GUIDANCE);
        }

        $wrappingStores[] = $store;

        // Laravel 12 and 13 expose no accessors for the resolved stores inside
        // these wrappers. Inspect their backing stores before Laravel can
        // silently pick a fallback, including stores registered in code.
        if ($store instanceof MemoizedStore) {
            /** @var CacheRepository $repository */
            $repository = new ReflectionProperty(MemoizedStore::class, 'repository')->getValue($store);
            $backingStore = $repository->getStore();
            self::assertSharedLockStore($backingStore, $wrappingStores);

            if (! $backingStore instanceof LockProvider) {
                throw new InvalidArgumentException('The memoized cache requires a backing store that implements LockProvider. '.self::LOCK_STORE_GUIDANCE);
            }
        }

        if ($store instanceof FailoverStore) {
            /** @var CacheManager $manager */
            $manager = new ReflectionProperty(FailoverStore::class, 'cache')->getValue($store);
            /** @var list<string> $storeNames */
            $storeNames = new ReflectionProperty(FailoverStore::class, 'stores')->getValue($store);

            if ($storeNames === []) {
                throw new InvalidArgumentException('The failover cache store has no backing stores. '.self::LOCK_STORE_GUIDANCE);
            }

            foreach ($storeNames as $storeName) {
                self::assertSharedLockStore($manager->store($storeName)->getStore(), $wrappingStores);
            }
        }
    }

    /** The same spelling used by the activity writer and the named clean command. */
    public static function normaliseLogName(string $logName): string
    {
        return strtolower(trim($logName));
    }

    public function policyFor(?string $logName): RetentionPolicyData
    {
        $normalised = $logName === null ? null : self::normaliseLogName($logName);
        $minimumAge = $this->isSecurityLog($normalised) ? $this->securityRetentionDays : $this->retentionDays;

        return ($normalised === null ? null : ($this->logPolicies[$normalised] ?? null))
            ?? new RetentionPolicyData($this->keepLatest, $minimumAge, max($minimumAge, $this->defaultMaxAgeDays ?? $minimumAge), null, $this->maxRows);
    }

    /**
     * Age expiry and log caps run first. The total cap then consumes the
     * oldest eligible rows across the remaining logs.
     */
    public function purge(int $minimumAgeInDays, ?string $onlyLogName = null, bool $isDryRun = false): RetentionPurgeResultData
    {
        if ($minimumAgeInDays > self::MAXIMUM_AGE_DAYS) {
            throw new InvalidArgumentException('The requested retention age exceeds the supported range.');
        }

        $activity = Activity::newConfiguredModel();
        $connection = $activity->getConnection();
        $onlyLogName = $onlyLogName === null ? null : self::normaliseLogName($onlyLogName);
        $purge = fn (): RetentionPurgeResultData => $this->purgeRows(
            $connection->table($activity->getTable())->useWritePdo(),
            $activity->getDateFormat(),
            $minimumAgeInDays,
            $onlyLogName,
            $isDryRun,
        );

        if ($isDryRun) {
            return $purge();
        }

        // A caller's transaction may already have taken a snapshot before
        // another purge committed. The lock cannot make that count current.
        if ($connection->transactionLevel() > 0 && $this->hasCapForScope($onlyLogName)) {
            throw new LogicException('Run live audit pruning with a row cap outside an existing audit database transaction.');
        }

        $lock = self::retentionLock();

        if (! $lock->get()) {
            throw new LockTimeoutException('An audit purge is already running. Retry after it completes.');
        }

        try {
            return $purge();
        } finally {
            $lock->release();
        }
    }

    private function hasCapForScope(?string $onlyLogName): bool
    {
        if ($onlyLogName !== null) {
            return ($this->logPolicies[$onlyLogName]->maxRows ?? null) !== null;
        }

        return $this->maxRows !== null || array_any($this->logPolicies, fn (RetentionPolicyData $policy): bool => $policy->maxRows !== null);
    }

    private function purgeRows(Builder $rows, string $dateFormat, int $minimumAgeInDays, ?string $onlyLogName, bool $isDryRun): RetentionPurgeResultData
    {
        $deadline = hrtime(true) + $this->maxSecondsPerRun * self::NANOSECONDS_PER_SECOND;
        $now = Carbon::now('UTC');
        $storedNow = $now->format($dateFormat);
        $securityCutoff = $now->copy()->subDays($this->securityRetentionDays)->format($dateFormat);
        /** @var list<string|null> $logNames */
        $logNames = $onlyLogName === null ? (clone $rows)->distinct()->pluck('log_name')->all() : [$onlyLogName];

        $deleted = ['general' => 0, 'security' => 0];
        $overBudget = [];
        $remainingScopes = [];
        $hasRemainingWork = false;

        foreach ($logNames as $logName) {
            if (hrtime(true) >= $deadline) {
                $hasRemainingWork = true;

                break;
            }

            $policy = $this->policyFor($logName);
            $storedFloor = $now->copy()->subDays(max($minimumAgeInDays, $policy->minimumAgeDays))->format($dateFormat);
            $ageCutoff = $now->copy()->subDays(max($minimumAgeInDays, $policy->maxAgeDays))->format($dateFormat);
            $log = (clone $rows)->where('log_name', $logName);
            $eligible = $this->eligibleRows($log, $policy->keepLatest, $storedNow, $storedFloor, $securityCutoff);

            $age = $this->pruneCandidates((clone $eligible)->where('created_at', '<', $ageCutoff), $deleted, $isDryRun, $deadline);

            if ($age['hasRemainingWork']) {
                $hasRemainingWork = true;

                break;
            }

            // This range avoids counting or processing the age candidates again
            // during a dry run, when all the previewed rows still exist.
            $eligible->where('created_at', '>=', $ageCutoff);

            if ($policy->maxRows !== null) {
                $cap = $this->pruneToCap($eligible, $log, $deleted, $isDryRun, $policy->maxRows, $age['count'], $deadline);
                $this->recordExcess($overBudget, $logName, $policy->maxRows, $cap['excess']);

                if ($cap['hasRemainingWork']) {
                    $hasRemainingWork = true;

                    break;
                }
            }

            $remainingScopes[] = $eligible;
        }

        // A named Spatie clean cannot enforce a table cap fairly without
        // deleting in logs outside the caller's scope.
        if (! $hasRemainingWork && $onlyLogName === null && $this->maxRows !== null && $remainingScopes !== []) {
            $totalCandidates = (clone $rows)->where(function (Builder $scopes) use ($remainingScopes): void {
                foreach ($remainingScopes as $scope) {
                    $scopes->addNestedWhereQuery($scope, 'or');
                }
            });
            $cap = $this->pruneToCap($totalCandidates, $rows, $deleted, $isDryRun, $this->maxRows, array_sum($deleted), $deadline);
            $this->recordExcess($overBudget, null, $this->maxRows, $cap['excess']);
            $hasRemainingWork = $cap['hasRemainingWork'];
        }

        if (! $isDryRun) {
            foreach ($overBudget as $warning) {
                event($warning);
            }
        }

        return new RetentionPurgeResultData($deleted['general'], $deleted['security'], $hasRemainingWork, $overBudget);
    }

    private function eligibleRows(Builder $log, int $keepLatest, string $now, string $floor, string $securityFloor): Builder
    {
        $eligible = (clone $log)->where('is_erasure_record', false)->where('created_at', '<', $floor)
            ->where(fn (Builder $holds) => $holds->whereNull('retain_until')->orWhere('retain_until', '<=', $now))
            // The database may compare names more loosely than PHP. Keep the
            // security floor even when a legacy spelling compares equal in SQL.
            ->where(fn (Builder $security) => $security->where('created_at', '<', $securityFloor)
                ->orWhereNull('log_name')->orWhereNotIn('log_name', $this->securityLogNames));

        if ($keepLatest > 0) {
            $boundary = (clone $log)->where('is_erasure_record', false)
                ->orderByDesc('created_at')->orderByDesc('id')
                ->offset($keepLatest - 1)->first(['id', 'created_at']);

            if ($boundary === null) {
                return $eligible->whereRaw('1 = 0');
            }

            $eligible->where(fn (Builder $before) => $before->where('created_at', '<', $boundary->created_at)
                ->orWhere(fn (Builder $tie) => $tie->where('created_at', $boundary->created_at)->where('id', '<', $boundary->id)));
        }

        return $eligible;
    }

    /**
     * Select small batches from the writer and reapply every guard in the
     * DELETE. Advance over selected ids even if a concurrent operation changed
     * them. A repeatable-read snapshot may otherwise return them forever.
     *
     * @param  array{general: int, security: int}  $totals
     * @param  (Closure(): int)|null  $refreshBudget
     * @return array{count: int, last: Candidate|null, hasRemainingWork: bool}
     */
    private function pruneCandidates(Builder $eligible, array &$totals, bool $isDryRun, int|float $deadline, ?int $capBudget = null, ?Closure $refreshBudget = null): array
    {
        $count = 0;
        $last = null;

        while ($capBudget !== 0) {
            if (hrtime(true) >= $deadline) {
                return ['count' => $count, 'last' => $last, 'hasRemainingWork' => true];
            }

            $query = clone $eligible;

            if ($last !== null) {
                $this->after($query, $last);
            }

            $remaining = $this->maxRowsPerRun - array_sum($totals);
            $limit = min($this->chunkSize, $remaining, $capBudget ?? $remaining);

            if ($limit === 0) {
                return ['count' => $count, 'last' => $last, 'hasRemainingWork' => $query->exists()];
            }

            /** @var list<Candidate> $candidates */
            $candidates = $query->orderBy('created_at')->orderBy('id')->limit($limit)->get(['id', 'created_at', 'log_name'])->all();

            if ($candidates === []) {
                break;
            }

            $last = end($candidates);
            $ids = [];

            foreach ($candidates as $candidate) {
                $ids[$this->isSecurityLog($candidate->log_name) ? 'security' : 'general'][] = $candidate->id;
            }

            $deletedInBatch = 0;

            foreach ($ids as $kind => $group) {
                if (hrtime(true) >= $deadline) {
                    return ['count' => $count + $deletedInBatch, 'last' => $last, 'hasRemainingWork' => true];
                }

                $removed = $isDryRun ? count($group) : (clone $eligible)->whereIn('id', $group)->delete();
                $totals[$kind] += $removed;
                $deletedInBatch += $removed;
            }

            $count += $deletedInBatch;

            if ($refreshBudget !== null && $deletedInBatch !== count($candidates)) {
                if (hrtime(true) >= $deadline) {
                    return ['count' => $count, 'last' => $last, 'hasRemainingWork' => true];
                }

                $capBudget = $refreshBudget();
            } elseif ($capBudget !== null) {
                $capBudget -= count($candidates);
            }
        }

        return ['count' => $count, 'last' => $last, 'hasRemainingWork' => false];
    }

    /** @param Candidate $cursor */
    private function after(Builder $query, object $cursor): void
    {
        $query->where(fn (Builder $after) => $after->where('created_at', '>', $cursor->created_at)
            ->orWhere(fn (Builder $tie) => $tie->where('created_at', $cursor->created_at)->where('id', '>', $cursor->id)));
    }

    private function excessRows(Builder $rows, int $maxRows, int $previewed): int
    {
        return max(0, $rows->count() - $previewed - $maxRows);
    }

    /**
     * Recount after a concurrent delete or hold so the cap can use the next
     * eligible rows. During a preview, carry the selected prefix into any
     * later cap because those selected rows are still present in storage.
     *
     * @param  array{general: int, security: int}  $totals
     * @return array{excess: ?int, hasRemainingWork: bool}
     */
    private function pruneToCap(Builder $eligible, Builder $population, array &$totals, bool $isDryRun, int $maxRows, int $priorCount, int|float $deadline): array
    {
        if (hrtime(true) >= $deadline) {
            return ['excess' => null, 'hasRemainingWork' => true];
        }

        $previewed = $isDryRun ? $priorCount : 0;
        $readExcess = fn (): int => $this->excessRows($population, $maxRows, $previewed);
        $capped = $this->pruneCandidates($eligible, $totals, $isDryRun, $deadline, $readExcess(), $readExcess);

        if ($isDryRun && $capped['last'] !== null) {
            $this->after($eligible, $capped['last']);
        }

        return [
            'excess' => hrtime(true) >= $deadline
                ? null
                : $this->excessRows($population, $maxRows, $isDryRun ? $previewed + $capped['count'] : 0),
            'hasRemainingWork' => $capped['hasRemainingWork'],
        ];
    }

    /** @param CapReport $warnings */
    private function recordExcess(array &$warnings, ?string $name, int $maxRows, ?int $excess): void
    {
        if ($excess !== null && $excess !== 0) {
            $warnings[] = new RetentionCapExceededEvent($name, $maxRows, $excess);
        }
    }

    private function isSecurityLog(?string $logName): bool
    {
        return $logName !== null && in_array(self::normaliseLogName($logName), $this->securityLogNames, true);
    }

    /** @return non-empty-list<string> */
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
     * @param  list<string>  $keys
     * @return array<array-key, mixed>
     */
    private static function settings(mixed $value, string $path, array $keys): array
    {
        if (! is_array($value)) {
            throw new InvalidArgumentException("{$path} must be an array.");
        }

        foreach (array_diff(array_keys($value), $keys) as $unknown) {
            throw new InvalidArgumentException("{$path}.{$unknown} is not a retention setting.");
        }

        return $value;
    }

    private static function rowCap(mixed $value, string $path): ?int
    {
        return $value === null ? null : self::integer($value, 1, "{$path} must be null or a positive integer.");
    }

    private static function age(mixed $value, int $minimum, string $path): int
    {
        $maximum = self::MAXIMUM_AGE_DAYS;

        if (! is_int($value) || $value < $minimum || $value > $maximum) {
            throw new InvalidArgumentException("{$path} must be an integer between {$minimum} and {$maximum} days.");
        }

        return $value;
    }

    private static function integer(mixed $value, int $minimum, string $message): int
    {
        if (! is_int($value) || $value < $minimum) {
            throw new InvalidArgumentException($message);
        }

        return $value;
    }
}
