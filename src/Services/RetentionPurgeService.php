<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Closure;
use Generator;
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
use Illuminate\Database\Connection;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Cache;
use InvalidArgumentException;
use LogicException;
use Qiick\Audit\Actions\ClearExpiredContextAction;
use Qiick\Audit\Data\RetentionPolicyData;
use Qiick\Audit\Data\RetentionPurgeResultData;
use Qiick\Audit\Events\RetentionCapExceededEvent;
use Qiick\Audit\Exceptions\RetentionDeadlineException;
use Qiick\Audit\Models\Activity;
use ReflectionProperty;
use stdClass;
use Throwable;

/**
 * Both command paths prune through the same indexed, bounded queries. Deleting
 * a sealed row records its position for chain verification. Erasure records
 * are permanent proof.
 *
 * @internal
 *
 * @phpstan-type Candidate object{id: int|string, created_at: string, log_name: ?string}
 * @phpstan-type PrunePass array{eligible: Builder, maxRows: null, isContext: bool}|array{eligible: Builder, population: Builder, actual: Builder, maxRows: int, name: ?string}
 * @phpstan-type RunTotals array{general: int, security: int, context: int, skipped: int}
 * @phpstan-type ContextCursor object{id: int|string, created_at: string}
 */
final readonly class RetentionPurgeService
{
    private const SECURITY_RETENTION_FLOOR = 730;

    /** The built-in security log: configured names extend it and never replace it. */
    private const string BUILT_IN_SECURITY_LOG = 'auth';

    // Keep UTC DATETIME cutoffs portable and below the date library's overflow range.
    private const MAXIMUM_AGE_DAYS = 365000;

    private const DEFAULT_KEEP_LATEST = 10000;

    private const DEFAULT_MAX_ROWS_PER_RUN = 20000;

    private const DEFAULT_MAX_SECONDS_PER_RUN = 30;

    private const NANOSECONDS_PER_SECOND = 1_000_000_000;

    private const PURGE_LOCK = 'qiick:audit:retention-purge';

    private const PURGE_LOCK_SECONDS = 86400;

    private const FAIR_START_KEY = 'qiick:audit:retention-next-pass:';

    private const CONTEXT_CURSOR_SUFFIX = ':context';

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
        /** @var list<string> */
        private array $contextKeys,
        private ?int $lockTimeoutSeconds,
        private ?int $statementTimeoutSeconds,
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

        $lockTimeoutSeconds = self::timeout($config->get('audit.prune.lock_timeout_seconds'), 'audit.prune.lock_timeout_seconds');
        $statementTimeoutSeconds = self::timeout($config->get('audit.prune.statement_timeout_seconds'), 'audit.prune.statement_timeout_seconds');

        $securityLogNames = self::logNames($config->get('audit.security_log_names'));

        $settings = self::settings($config->get('audit.retention', []), 'audit.retention', ['keep_latest', 'max_age_days', 'max_rows', 'logs', 'context_keys']);
        $settings += ['keep_latest' => self::DEFAULT_KEEP_LATEST, 'max_age_days' => null, 'max_rows' => null, 'logs' => [], 'context_keys' => ['ip', 'ip_address', 'user_agent', 'identifier', 'identifier_hash']];
        $keepLatest = self::integer($settings['keep_latest'], 0, 'audit.retention.keep_latest must be a non-negative integer.');
        $defaultMaxAgeDays = $settings['max_age_days'] === null
            ? null
            : self::age($settings['max_age_days'], $retentionDays, 'audit.retention.max_age_days');
        $maxRows = self::rowCap($settings['max_rows'], 'audit.retention.max_rows');

        $contextKeys = self::contextKeys($settings['context_keys']);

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

        return new self($retentionDays, $securityRetentionDays, $securityLogNames, $chunkSize, $maxRowsPerRun, $maxSecondsPerRun, $keepLatest, $defaultMaxAgeDays, $maxRows, $logPolicies, $contextKeys, $lockTimeoutSeconds, $statementTimeoutSeconds);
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

    /** The limits of the purge for a product's own statements, valid even when the retention policy is not. */
    public static function statementLimits(ConfigRepository $config): RetentionStatementLimitService
    {
        $activity = Activity::newConfiguredModel();

        return new RetentionStatementLimitService(
            $activity->getConnection(),
            $activity->getTable(),
            INF,
            self::timeout($config->get('audit.prune.lock_timeout_seconds'), 'audit.prune.lock_timeout_seconds'),
            self::timeout($config->get('audit.prune.statement_timeout_seconds'), 'audit.prune.statement_timeout_seconds'),
        );
    }

    /**
     * The rows a product may strip among those it selects. Its conditions are
     * nested, so an `or` in them cannot reach past the guards.
     */
    public function clearableRows(Builder $selected): Builder
    {
        $activity = Activity::newConfiguredModel();
        $now = Carbon::now('UTC');
        $rows = $activity->getConnection()->table($activity->getTable())->addNestedWhereQuery($selected)
            ->where('is_erasure_record', false)
            ->where('created_at', '<', $activity->fromDateTime($now->copy()->subDays($this->securityRetentionDays)));

        return $this->withoutHeldRows($rows, (string) $activity->fromDateTime($now));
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
     * Age and cap passes take turns under the shared retention lock.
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
            $connection,
            $activity->getTable(),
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

        $heldLocks = [$lock];
        // A fatal error, such as reaching the memory limit, skips catch and finally, and the lease lasts a day.
        register_shutdown_function(static function () use ($connection, &$heldLocks): void {
            foreach ($heldLocks as $heldLock) {
                self::releaseAfterFatalError($connection, $heldLock);
            }
        });

        try {
            $result = $purge();
        } catch (Throwable $purgeFailure) {
            RetentionStatementLimitService::withoutMasking(static fn () => $lock->release());

            throw $purgeFailure;
        } finally {
            $heldLocks = [];
        }

        $lock->release();

        return $result;
    }

    /** Frees the lock while PHP shuts down. The cache can share the connection the purge was using. */
    public static function releaseAfterFatalError(Connection $connection, Lock $lock): void
    {
        // Nothing the purge held in memory is freed yet.
        ini_set('memory_limit', '-1');

        // An open transaction would take the release back with it.
        RetentionStatementLimitService::withoutMasking(static fn () => $connection->rollBack(toLevel: 0));
        RetentionStatementLimitService::withoutMasking(static fn () => $lock->release());
    }

    private function hasCapForScope(?string $onlyLogName): bool
    {
        if ($onlyLogName !== null) {
            return ($this->logPolicies[$onlyLogName]->maxRows ?? null) !== null;
        }

        return $this->maxRows !== null || array_any($this->logPolicies, fn (RetentionPolicyData $policy): bool => $policy->maxRows !== null);
    }

    private function purgeRows(Connection $connection, string $table, string $dateFormat, int $minimumAgeInDays, ?string $onlyLogName, bool $isDryRun): RetentionPurgeResultData
    {
        $deadline = hrtime(true) + $this->maxSecondsPerRun * self::NANOSECONDS_PER_SECOND;
        $limits = new RetentionStatementLimitService($connection, $table, $deadline, $this->lockTimeoutSeconds, $this->statementTimeoutSeconds);
        $rows = $connection->table($table)->useWritePdo();
        $cursorKey = sprintf('%s%s', self::FAIR_START_KEY, hash('sha256', serialize([$connection->getDatabaseName(), $table, $onlyLogName])));
        $position = $this->storedPosition($cursorKey);
        $contextCursor = $this->storedContextCursor($cursorKey);
        $passes = [];
        $totals = ['general' => 0, 'security' => 0, 'context' => 0, 'skipped' => 0];
        $unmetCaps = [];
        $failedPartitions = [];

        try {
            $hasRemainingWork = $limits->run(function () use ($connection, $table, $rows, $dateFormat, $minimumAgeInDays, $onlyLogName, $isDryRun, $position, $limits, &$contextCursor, &$passes, &$totals, &$unmetCaps, &$failedPartitions): bool {
                $failedPartitions = ActivityChainService::blockedPartitions($connection, $table);
                $passes = $this->retentionPasses($rows, $dateFormat, $minimumAgeInDays, $onlyLogName);

                return $this->runPasses($passes, $rows, $table, $limits, $isDryRun, $position, $contextCursor, $totals, $unmetCaps, $failedPartitions);
            });
        } catch (RetentionDeadlineException) {
            // No statement was interrupted, so the counts are exact.
            $hasRemainingWork = true;
        } catch (Throwable $purgeFailure) {
            if (! $isDryRun) {
                // The next run starts elsewhere, so one blocked pass cannot starve the others.
                RetentionStatementLimitService::withoutMasking(fn () => $this->saveProgress($cursorKey, $position, count($passes), $contextCursor));
            }

            throw $purgeFailure;
        }

        if (! $isDryRun) {
            if ($hasRemainingWork) {
                $this->saveProgress($cursorKey, $position, count($passes), $contextCursor);
            } else {
                Cache::forget($cursorKey);
                Cache::forget($cursorKey.self::CONTEXT_CURSOR_SUFFIX);
            }

            foreach ($unmetCaps as $warning) {
                event($warning);
            }
        }

        $failedChains = array_map(fn (string $partition): string => $partition === '' ? 'instance' : $partition, array_keys($failedPartitions));

        return new RetentionPurgeResultData($totals['general'], $totals['security'], $hasRemainingWork, array_values($unmetCaps), $totals['context'], $failedChains);
    }

    /**
     * Returns whether eligible work remains. The totals and caps are references,
     * so a run stopped by its deadline still reports what it did.
     *
     * @param  list<PrunePass>  $passes
     * @param  ContextCursor|null  $contextCursor
     * @param  RunTotals  $totals
     * @param  array<int, RetentionCapExceededEvent>  $unmetCaps
     * @param  array<string, true>  $failedPartitions
     */
    private function runPasses(array $passes, Builder $rows, string $table, RetentionStatementLimitService $limits, bool $isDryRun, int $position, ?object &$contextCursor, array &$totals, array &$unmetCaps, array &$failedPartitions): bool
    {
        $queue = array_keys($passes);
        $earlierPasses = array_splice($queue, 0, $position % max(1, count($passes)));
        $queue = array_merge($queue, $earlierPasses);
        $previewedScopes = [];
        $previewedProofs = 0;
        $pending = [];

        while ($queue !== []) {
            $remainingPasses = count($queue);
            $index = array_shift($queue);
            $pass = $passes[$index];
            $available = $this->maxRowsPerRun - array_sum($totals);
            $share = intdiv($available, $remainingPasses) + ($available % $remainingPasses === 0 ? 0 : 1);

            $eligible = ActivityChainService::withoutHistoricalRows(clone $this->withoutPreviewedRows($pass['eligible'], $rows, $previewedScopes), $table)
                ->whereNotIn('chain_partition', array_keys($failedPartitions));

            $readExcess = null;
            $capBudget = null;
            $deferTableCap = false;

            if ($pass['maxRows'] !== null) {
                $population = $this->withoutPreviewedRows($pass['population'], $rows, $previewedScopes);
                $maxRows = $pass['maxRows'];
                $readExcess = fn (): int => $this->excessRows($population, $maxRows, $pass['name'], $previewedProofs);
                $capBudget = $readExcess();
                $deferTableCap = $pass['name'] === null && $capBudget !== 0
                    && $this->hasActionableLogCaps($passes, $rows, $previewedScopes, $previewedProofs);
            }

            $outcome = match (true) {
                $deferTableCap => ['hasRemainingWork' => true],
                $pass['maxRows'] === null && $pass['isContext'] => ['hasRemainingWork' => $this->clearExpiredContext((clone $pass['eligible'])->whereNotIn('chain_partition', array_keys($failedPartitions)), $limits, $totals, $isDryRun, $share, $contextCursor, $previewedProofs)],
                default => $this->pruneCandidates($eligible, $limits, $totals, $isDryRun, $share, $capBudget, $readExcess, $failedPartitions),
            };
            $pending[$index] = $outcome['hasRemainingWork'];

            $canRetry = $deferTableCap ? $queue !== [] : $share < $available;

            if ($outcome['hasRemainingWork'] && $canRetry) {
                // Reclaim spare capacity or retry the table cap after queued log work.
                $queue[] = $index;
            }

            if ($isDryRun && isset($outcome['last'])) {
                // Earlier preview scopes already account for any overlap in this prefix.
                $previewed = ActivityChainService::withoutHistoricalRows(clone $pass['eligible'], $table)
                    ->whereNotIn('chain_partition', array_keys($failedPartitions));
                $this->through($previewed, $outcome['last']);
                $previewedScopes[] = $previewed;
            }

            if ($pass['maxRows'] !== null) {
                $actual = $this->withoutPreviewedRows($pass['actual'], $rows, $previewedScopes);
                $this->recordExcess($unmetCaps, $index, $pass['name'], $pass['maxRows'], $this->excessRows($actual, $pass['maxRows'], $pass['name'], $previewedProofs));
            }
        }

        return in_array(true, $pending, true);
    }

    private function storedPosition(string $key): int
    {
        $position = Cache::get($key);

        return is_int($position) ? max(0, $position) : 0;
    }

    /**
     * Advance one starting slot per partial run, regardless of where it
     * stopped. A run that stopped before it knew its passes counts on.
     */
    private function advancePosition(string $key, int $position, int $passCount): void
    {
        Cache::put($key, $passCount === 0 ? $position + 1 : ($position + 1) % $passCount);
    }

    /** @param ContextCursor|null $contextCursor */
    private function saveProgress(string $key, int $position, int $passCount, ?object $contextCursor): void
    {
        $this->advancePosition($key, $position, $passCount);

        if ($contextCursor === null) {
            Cache::forget($key.self::CONTEXT_CURSOR_SUFFIX);
        } else {
            Cache::put($key.self::CONTEXT_CURSOR_SUFFIX, [$this->contextKeys, $contextCursor->id, $contextCursor->created_at]);
        }
    }

    /** @return ContextCursor|null null also after the configured keys changed, because skipped entries may match now */
    private function storedContextCursor(string $key): ?object
    {
        $stored = Cache::get($key.self::CONTEXT_CURSOR_SUFFIX);

        if (! is_array($stored)) {
            return null;
        }

        [$contextKeys, $id, $createdAt] = $stored + [null, null, null];

        return $contextKeys === $this->contextKeys && (is_int($id) || is_string($id)) && is_string($createdAt)
            ? (object) ['id' => $id, 'created_at' => $createdAt]
            : null;
    }

    /**
     * The table cap only removes additional rows after log caps have had
     * their effect. Blocked log caps must not indefinitely defer the table cap.
     *
     * @param  list<PrunePass>  $passes
     * @param  list<Builder>  $previewed
     */
    private function hasActionableLogCaps(array $passes, Builder $rows, array $previewed, int $previewedProofs): bool
    {
        foreach ($passes as $pass) {
            if ($pass['maxRows'] === null || $pass['name'] === null) {
                continue;
            }

            $population = $this->withoutPreviewedRows($pass['population'], $rows, $previewed);
            $eligible = $this->withoutPreviewedRows($pass['eligible'], $rows, $previewed);

            if ($this->excessRows($population, $pass['maxRows'], $pass['name'], $previewedProofs) !== 0 && $eligible->exists()) {
                return true;
            }
        }

        return false;
    }

    /**
     * Age and cap passes get separate shares. A cap counts the population
     * after projected age expiry so an incomplete age pass cannot cause it
     * to delete additional rows that would otherwise stay within the cap.
     *
     * @return list<PrunePass>
     */
    private function retentionPasses(Builder $rows, string $dateFormat, int $minimumAgeInDays, ?string $onlyLogName): array
    {
        $now = Carbon::now('UTC');
        $storedNow = $now->format($dateFormat);
        $securityCutoff = $now->copy()->subDays($this->securityRetentionDays)->format($dateFormat);
        $passes = [];
        $expiryScopes = [];
        $capScopes = [];
        $contextScopes = [];

        foreach ($this->logNamesToPurge($rows, $onlyLogName) as $logName) {
            $policy = $this->policyFor($logName);
            $storedFloor = $now->copy()->subDays(max($minimumAgeInDays, $policy->minimumAgeDays))->format($dateFormat);
            $ageCutoff = $now->copy()->subDays(max($minimumAgeInDays, $policy->maxAgeDays))->format($dateFormat);
            $log = (clone $rows)->where('log_name', $logName);
            $oldestKept = $this->oldestKeptRow($log, $policy->keepLatest);
            $eligible = $this->eligibleRows($log, $policy->keepLatest, $oldestKept, $storedNow, $storedFloor, $securityCutoff);
            $expiry = (clone $eligible)->where('created_at', '<', $ageCutoff);
            $cap = $eligible->where('created_at', '>=', $ageCutoff);

            $passes[] = ['eligible' => $expiry, 'maxRows' => null, 'isContext' => false];

            if ($policy->maxRows !== null) {
                $population = (clone $log)->whereNotIn('id', (clone $expiry)->select('id'));
                $passes[] = ['eligible' => $cap, 'population' => $population, 'actual' => $log, 'maxRows' => $policy->maxRows, 'name' => $logName];
            }

            $expiryScopes[] = $expiry;
            $capScopes[] = $cap;

            if ($policy->keepLatest > 0) {
                $contextCutoff = $now->copy()->subDays(max($minimumAgeInDays, $policy->maxAgeDays, $this->securityRetentionDays))->format($dateFormat);
                $contextScopes[] = $this->expiredKeptRows($log, $oldestKept, $storedNow, $contextCutoff);
            }
        }

        if ($onlyLogName === null && $this->maxRows !== null && $capScopes !== []) {
            $population = $this->withoutPreviewedRows($rows, $rows, $expiryScopes);
            $passes[] = ['eligible' => $this->combineScopes($rows, $capScopes), 'population' => $population, 'actual' => $rows, 'maxRows' => $this->maxRows, 'name' => null];
        }

        if ($this->contextKeys !== [] && $contextScopes !== []) {
            $context = $this->combineScopes($rows, $contextScopes)->where(function (Builder $keys): void {
                foreach ($this->contextKeys as $contextKey) {
                    // As text: PostgreSQL refuses to read a whole JSON document over one \u0000 a visitor typed.
                    $keys->orWhereLike('properties', '%"'.$contextKey.'"%');
                }
            });

            if ($context->exists()) {
                $passes[] = ['eligible' => $context, 'maxRows' => null, 'isContext' => true];
            }
        }

        return $passes;
    }

    /**
     * Distinct stored log names, including a null name, in engine ORDER BY order.
     *
     * @return Generator<int, string|null>
     */
    private function logNamesToPurge(Builder $rows, ?string $onlyLogName): Generator
    {
        if ($onlyLogName !== null) {
            yield $onlyLogName;

            return;
        }

        foreach (ActivityPageService::distinctPages($rows, 'log_name') as $page) {
            foreach ($page as $logName) {
                yield $logName;
            }
        }
    }

    /**
     * The entries only keep_latest protects. The purge never deletes these, so
     * no entry loses its context in the run that would delete it.
     *
     * @param  stdClass|null  $oldestKept  null keeps the whole log
     */
    private function expiredKeptRows(Builder $log, ?stdClass $oldestKept, string $now, string $contextCutoff): Builder
    {
        $expired = $this->withoutHeldRows((clone $log)->where('is_erasure_record', false)->where('created_at', '<', $contextCutoff), $now);

        return $oldestKept === null ? $expired : $expired->where(fn (Builder $kept) => $kept
            ->where('created_at', '>', $oldestKept->created_at)
            ->orWhere(fn (Builder $tie) => $tie->where('created_at', $oldestKept->created_at)->where('id', '>=', $oldestKept->id)));
    }

    private function withoutHeldRows(Builder $rows, string $now): Builder
    {
        return $rows->where(fn (Builder $holds) => $holds->whereNull('retain_until')->orWhere('retain_until', '<=', $now));
    }

    /** @param list<Builder> $scopes */
    private function combineScopes(Builder $rows, array $scopes): Builder
    {
        return (clone $rows)->where(function (Builder $groups) use ($scopes): void {
            foreach ($scopes as $scope) {
                $groups->addNestedWhereQuery($scope, 'or');
            }
        });
    }

    /** @param list<Builder> $previewed */
    private function withoutPreviewedRows(Builder $scope, Builder $rows, array $previewed): Builder
    {
        return $previewed === [] ? $scope : (clone $scope)->whereNotIn('id', $this->combineScopes($rows, $previewed)->select('id'));
    }

    private function oldestKeptRow(Builder $log, int $keepLatest): ?stdClass
    {
        return $keepLatest === 0 ? null : (clone $log)->where('is_erasure_record', false)
            ->orderByDesc('created_at')->orderByDesc('id')
            ->offset($keepLatest - 1)->first(['id', 'created_at']);
    }

    private function eligibleRows(Builder $log, int $keepLatest, ?stdClass $oldestKept, string $now, string $floor, string $securityFloor): Builder
    {
        $eligible = $this->withoutHeldRows((clone $log)->where('is_erasure_record', false)->where('created_at', '<', $floor), $now)
            // The database may compare names more loosely than PHP. Keep the
            // security floor even when a legacy spelling compares equal in SQL.
            ->where(fn (Builder $security) => $security->where('created_at', '<', $securityFloor)
                ->orWhereNull('log_name')->orWhereNotIn('log_name', $this->securityLogNames));

        if ($keepLatest === 0) {
            return $eligible;
        }

        if ($oldestKept === null) {
            return $eligible->whereRaw('1 = 0');
        }

        return $eligible->where(fn (Builder $before) => $before->where('created_at', '<', $oldestKept->created_at)
            ->orWhere(fn (Builder $tie) => $tie->where('created_at', $oldestKept->created_at)->where('id', '<', $oldestKept->id)));
    }

    /**
     * Returns whether work remains. The text match can also find a key deeper
     * in the document. Such an entry stays, matches again and costs time, so every
     * entry read counts toward the row budget and as the first batch. The cursor
     * lasts until the scan reaches the end, also across runs, so the entries it
     * skipped cannot keep it from the ones behind them.
     *
     * @param  RunTotals  $totals
     * @param  ContextCursor|null  $cursor
     */
    private function clearExpiredContext(Builder $expired, RetentionStatementLimitService $limits, array &$totals, bool $isDryRun, int $share, ?object &$cursor, int &$previewedProofs): bool
    {
        $action = new ClearExpiredContextAction(config(), $this->contextKeys);
        $remaining = clone $expired;

        if ($cursor !== null) {
            $this->after($remaining, $cursor);
        }

        while ($share > 0) {
            $entries = ActivityPageService::withoutJsonInSort((clone $remaining)->select(['id', 'created_at']))->orderBy('created_at')->orderBy('id')
                // At most what one proof covers, so each batch writes exactly one.
                ->limit(min($this->chunkSize, $share, ActivityChainService::ERASED_ROWS_PER_RECORD))->get()->all();

            if ($entries === []) {
                break;
            }

            /** @var list<int|string> $entryIds */
            $entryIds = array_column($entries, 'id');
            $ids = [];

            foreach ($action->entriesWithContext($expired, $entryIds) as $entry) {
                /** @var int|string $id */
                $id = $entry->id;
                $ids[] = $id;
            }

            $cleared = $isDryRun || $ids === [] ? count($ids) : $action->execute($expired, $ids);
            $limits->enforceDeadline();
            $previewedProofs += $isDryRun && $ids !== [] ? 1 : 0;
            $totals['context'] += $cleared;
            $totals['skipped'] += count($entries) - $cleared;
            $share -= count($entries);

            // Only now: the next run must read a batch that failed again.
            /** @var ContextCursor $last */
            $last = end($entries);
            $cursor = $last;
            $remaining = clone $expired;
            $this->after($remaining, $last);
        }

        if ($remaining->exists()) {
            return true;
        }

        $cursor = null;

        return false;
    }

    /**
     * Reapply the eligibility guards in the DELETE. A candidate that changed
     * concurrently still advances the cursor so a snapshot cannot loop on it.
     *
     * @param  RunTotals  $totals
     * @param  (Closure(): int)|null  $refreshCap
     * @param  array<string, true>  $failedPartitions
     * @return array{hasRemainingWork: bool, last?: Candidate|null}
     */
    private function pruneCandidates(Builder $eligible, RetentionStatementLimitService $limits, array &$totals, bool $isDryRun, int $share, ?int $capBudget, ?Closure $refreshCap, array &$failedPartitions): array
    {
        $last = null;

        while ($capBudget !== 0) {
            $query = (clone $eligible)->whereNotIn('chain_partition', array_keys($failedPartitions));

            if ($last !== null) {
                $this->after($query, $last);
            }

            $limit = min($this->chunkSize, $share, $capBudget ?? $share);

            if ($limit === 0) {
                return ['hasRemainingWork' => $query->exists(), 'last' => $last];
            }

            /** @var list<Candidate> $candidates */
            $candidates = $query->orderBy('created_at')->orderBy('id')->limit($limit)->get(['id', 'created_at', 'log_name'])->all();

            if ($candidates === []) {
                return ['hasRemainingWork' => false, 'last' => $last];
            }

            $last = end($candidates);
            $ids = [];

            foreach ($candidates as $candidate) {
                $ids[$this->isSecurityLog($candidate->log_name) ? 'security' : 'general'][] = $candidate->id;
            }

            $deletedInBatch = 0;

            foreach ($ids as $kind => $group) {
                $removed = $isDryRun ? count($group) : ActivityChainService::prune((clone $eligible)->whereIn('id', $group), $this, $failedPartitions);
                $totals[$kind] += $removed;
                $deletedInBatch += $removed;
            }

            $limits->enforceDeadline();
            $share -= $deletedInBatch;

            if ($refreshCap !== null && $deletedInBatch !== count($candidates)) {
                $capBudget = $refreshCap();
            } elseif ($capBudget !== null) {
                $capBudget -= $deletedInBatch;
            }
        }

        return ['hasRemainingWork' => false, 'last' => $last];
    }

    /** @param object{id: int|string, created_at: string} $cursor */
    private function after(Builder $query, object $cursor): void
    {
        $query->where(fn (Builder $after) => $after->where('created_at', '>', $cursor->created_at)
            ->orWhere(fn (Builder $tie) => $tie->where('created_at', $cursor->created_at)->where('id', '>', $cursor->id)));
    }

    /** @param Candidate $cursor */
    private function through(Builder $query, object $cursor): void
    {
        $query->where(fn (Builder $through) => $through->where('created_at', '<', $cursor->created_at)
            ->orWhere(fn (Builder $tie) => $tie->where('created_at', $cursor->created_at)->where('id', '<=', $cursor->id)));
    }

    /** A live run also counts the proofs its context pass wrote, so a preview adds them. */
    private function excessRows(Builder $rows, int $maxRows, ?string $logName, int $previewedProofs): int
    {
        $proofs = in_array($logName, [null, ActivityChainService::ERASURE_LOG_NAME], true) ? $previewedProofs : 0;

        return max(0, $rows->count() + $proofs - $maxRows);
    }

    /** @param array<int, RetentionCapExceededEvent> $warnings */
    private function recordExcess(array &$warnings, int $index, ?string $name, int $maxRows, int $excess): void
    {
        if ($excess !== 0) {
            $warnings[$index] = new RetentionCapExceededEvent($name, $maxRows, $excess);
        } else {
            unset($warnings[$index]);
        }
    }

    private function isSecurityLog(?string $logName): bool
    {
        return $logName !== null && in_array(self::normaliseLogName($logName), $this->securityLogNames, true);
    }

    /** @return non-empty-list<string> */
    private static function logNames(mixed $configuredNames): array
    {
        $message = 'audit.security_log_names must be a list of log names.';

        if (! is_array($configuredNames) || ! array_is_list($configuredNames)) {
            throw new InvalidArgumentException($message);
        }

        $logNames = [self::BUILT_IN_SECURITY_LOG];

        foreach ($configuredNames as $configuredName) {
            if (! is_string($configuredName) || self::normaliseLogName($configuredName) === '') {
                throw new InvalidArgumentException($message);
            }

            $logNames[] = self::normaliseLogName($configuredName);
        }

        return array_values(array_unique($logNames));
    }

    /** @return list<string> */
    public static function contextKeys(mixed $configuredKeys, string $source = 'audit.retention.context_keys'): array
    {
        $message = $source.' must be a list of property names of letters, digits, _ and -. It cannot contain api_key_id or api_key_created_by.';

        if (! is_array($configuredKeys) || ! array_is_list($configuredKeys)) {
            throw new InvalidArgumentException($message);
        }

        $contextKeys = [];

        // The API key attribution has an indexed copy in its own column, which only an erasure clears.
        foreach ($configuredKeys as $configuredKey) {
            if (! is_string($configuredKey) || preg_match('/\A[\w-]+\z/', $configuredKey) !== 1 || in_array($configuredKey, ['api_key_id', 'api_key_created_by'], true)) {
                throw new InvalidArgumentException($message);
            }

            $contextKeys[] = $configuredKey;
        }

        return $contextKeys;
    }

    private static function timeout(mixed $value, string $path): ?int
    {
        if ($value === null) {
            return null;
        }

        $message = "{$path} must be null or a positive integer shorter than the retention lock lease.";
        $seconds = self::integer($value, 1, $message);

        return $seconds < self::PURGE_LOCK_SECONDS ? $seconds : throw new InvalidArgumentException($message);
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
