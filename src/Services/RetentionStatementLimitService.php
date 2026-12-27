<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Carbon\CarbonInterface;
use Closure;
use Illuminate\Database\Connection;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\PostgresConnection;
use Qiick\Audit\Exceptions\RetentionDeadlineException;
use Throwable;

/**
 * Bounds every statement one purge runs on the audit tables. Once the first
 * batch is done, none starts past the deadline, and the database session gives each one short lock and
 * statement timeouts. Other statements keep the normal session, because the
 * cache can share this connection: a limit that failed the release of the
 * purge lock would leave it held for its whole lease.
 *
 * shortcut: a running DELETE or UPDATE on MySQL has no time limit, only its
 * lock waits do, and a statement Laravel retries on a new connection runs
 * without the limits. Upgrade when either has a server setting or a hook.
 *
 * @internal
 */
final class RetentionStatementLimitService
{
    private readonly string $activityTarget;

    private bool $isActive = false;

    private bool $isLimited = false;

    private bool $isDeadlineEnforced = false;

    /** @var array<string, int|float|string> */
    private array $originalSettings = [];

    public function __construct(
        private readonly Connection $connection,
        string $table,
        private readonly int|float $deadline,
        private readonly ?int $lockTimeoutSeconds,
        private readonly ?int $statementTimeoutSeconds,
    ) {
        // The exact quoted names: a lock table may be named activity_log_locks,
        // sit in a schema named activity_log or, on PostgreSQL, differ only in
        // case. So only the keywords ignore case.
        $grammar = $connection->getQueryGrammar();
        $quotedTable = preg_quote($grammar->wrapTable($table), '/');
        $quotedEvidenceTable = preg_quote($grammar->wrapTable(ActivityChainService::EVIDENCE_TABLE), '/');
        $this->activityTarget = "/\\b(?i:from|into|update|join) (?:{$quotedTable}|{$quotedEvidenceTable})(?!\\.)/";
    }

    /**
     * @template TResult
     *
     * @param  Closure(): TResult  $work
     * @return TResult
     *
     * @throws RetentionDeadlineException when the next statement would start past an enforced deadline
     */
    public function run(Closure $work): mixed
    {
        // PostgreSQL refuses to restore a setting in a failed transaction, and
        // dropping the session would take the caller's own work with it.
        $hasSessionLimits = $this->connection->transactionLevel() === 0;
        $this->isActive = true;
        // Laravel cannot unregister the hook, so it stays inert after the run.
        $this->connection->beforeExecuting(fn (string $query) => $this->beforeStatement($query, $hasSessionLimits));

        try {
            return $work();
        } finally {
            $this->isActive = false;

            // Also when the last statement already restored them: a rollback
            // on PostgreSQL brings back the values from before its transaction.
            try {
                $this->setSession($this->originalSettings);
            } catch (Throwable $restoreFailure) {
                $this->dropSession($restoreFailure);
            }
        }
    }

    /** Called after the first batch, so slow reads before it cannot stall every purge. */
    public function enforceDeadline(): void
    {
        $this->isDeadlineEnforced = true;
    }

    /** Runs cleanup or reporting whose own failure must not replace the error that led to it. */
    public static function withoutMasking(Closure $cleanup): void
    {
        try {
            $cleanup();
        } catch (Throwable $cleanupFailure) {
            rescue(static fn () => report($cleanupFailure), report: false);
        }
    }

    private function beforeStatement(string $query, bool $hasSessionLimits): void
    {
        if (! $this->isActive) {
            return;
        }

        $isActivityStatement = preg_match($this->activityTarget, $query) === 1;

        if ($hasSessionLimits && $isActivityStatement !== $this->isLimited) {
            $isActivityStatement ? $this->limitSession() : $this->liftSessionLimits();
        }

        // Last, because changing the session takes time too.
        if ($isActivityStatement && hrtime(true) >= $this->deadline && $this->isDeadlineEnforced) {
            throw new RetentionDeadlineException('The activity purge reached its time budget.');
        }
    }

    private function limitSession(): void
    {
        $limits = $this->sessionLimits();

        if ($limits !== []) {
            // Through Laravel, which replaces a lost connection. Kept before
            // the change, so a failure halfway is still undone.
            $this->originalSettings = $this->readSession(array_keys($limits));
            $this->setSession($limits);
        }

        $this->isLimited = true;
    }

    private function liftSessionLimits(): void
    {
        try {
            $this->setSession($this->originalSettings);
        } catch (Throwable $restoreFailure) {
            // Dropping the session now would let the rest of the purge's own
            // transaction commit in parts. Roll it back; run() drops the session.
            if ($this->connection->transactionLevel() > 0) {
                throw $restoreFailure;
            }

            $this->dropSession($restoreFailure);
        }

        $this->isLimited = false;
    }

    /** A session that keeps the short limits must not serve other work. Drop it first: reporting can fail too. */
    private function dropSession(Throwable $restoreFailure): void
    {
        $this->connection->disconnect();
        self::withoutMasking(static fn () => report($restoreFailure));
    }

    /** @return array<string, int|string> the value of each configured limit in the unit of its setting */
    private function sessionLimits(): array
    {
        $lockSeconds = $this->lockTimeoutSeconds;
        $statementSeconds = $this->statementTimeoutSeconds;
        $limits = [];

        if ($this->connection instanceof PostgresConnection) {
            $limits = [
                'lock_timeout' => $lockSeconds === null ? null : "{$lockSeconds}s",
                'statement_timeout' => $statementSeconds === null ? null : "{$statementSeconds}s",
            ];
        } elseif ($this->connection instanceof MySqlConnection) {
            $this->connection->reconnectIfMissingConnection();
            $limits = ['innodb_lock_wait_timeout' => $lockSeconds, 'lock_wait_timeout' => $lockSeconds];
            $limits += $this->connection->isMaria()
                ? ['max_statement_time' => $statementSeconds]
                : ['max_execution_time' => $statementSeconds === null ? null : $statementSeconds * CarbonInterface::MILLISECONDS_PER_SECOND];
        }

        return array_filter($limits, static fn (int|string|null $limit): bool => $limit !== null);
    }

    /**
     * @param  list<string>  $names
     * @return array<string, int|float|string>
     */
    private function readSession(array $names): array
    {
        $isPostgres = $this->connection instanceof PostgresConnection;
        $columns = array_map(fn (string $name): string => $isPostgres ? "current_setting('{$name}') as {$name}" : "@@session.{$name} as {$name}", $names);
        /** @var array<string, int|float|string> $settings */
        $settings = (array) $this->connection->selectOne('select '.implode(', ', $columns), useReadPdo: false);

        return $settings;
    }

    /**
     * Straight to the driver: a query listener or hook of the application must
     * not run its own statements on this connection while the limits apply.
     *
     * @param  array<string, int|float|string>  $settings
     */
    private function setSession(array $settings): void
    {
        if ($settings === []) {
            return;
        }

        $isPostgres = $this->connection instanceof PostgresConnection;
        $changes = array_map(
            fn (string $name, int|float|string $value): string => $isPostgres ? "set_config('{$name}', '{$value}', false)" : "session {$name} = {$value}",
            array_keys($settings),
            $settings,
        );

        // One statement, so the settings change together.
        $this->connection->getPdo()->exec(($isPostgres ? 'select ' : 'set ').implode(', ', $changes));
    }
}
