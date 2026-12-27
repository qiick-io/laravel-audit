<?php

declare(strict_types=1);

use Illuminate\Database\Connection;
use Illuminate\Database\MariaDbConnection;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\PostgresConnection;
use Illuminate\Database\QueryException;
use Illuminate\Database\SQLiteConnection;
use Illuminate\Support\Facades\Exceptions;
use Qiick\Audit\Exceptions\RetentionDeadlineException;
use Qiick\Audit\Services\AuditSnapshotService;
use Qiick\Audit\Services\RetentionStatementLimitService;
use Qiick\Audit\Tests\Support\PurgeClock;

/*
 * Every engine's connection class runs here against a recorded server, so the
 * session changes and their failures are proven without one. The real engines
 * run in tests/Feature/RetentionStatementLimitTest.php.
 */

/** What the recorded server received, and the query fragments it refuses, each once per listed count. */
final class RecordedStatements
{
    /** @var list<string> */
    public static array $queries = [];

    /** @var array<string, int> */
    public static array $refusals = [];

    public static function answer(string $query): mixed
    {
        self::$queries[] = $query;

        foreach (self::$refusals as $fragment => $remaining) {
            if ($remaining > 0 && str_contains($query, $fragment)) {
                self::$refusals[$fragment]--;

                throw new QueryException('recorded', $query, [], new PDOException('Simulated refusal.'));
            }
        }

        if (str_starts_with($query, 'select @@session')) {
            return [(object) (str_contains($query, 'max_statement_time')
                ? ['innodb_lock_wait_timeout' => 50, 'lock_wait_timeout' => 86400, 'max_statement_time' => '0.000000']
                : ['innodb_lock_wait_timeout' => 50, 'lock_wait_timeout' => 86400, 'max_execution_time' => 0])];
        }

        return str_starts_with($query, 'select current_setting') ? [(object) ['lock_timeout' => '0', 'statement_timeout' => '1min']] : [];
    }
}

trait RecordsStatements
{
    public function select($query, $bindings = [], $useReadPdo = true, array $fetchUsing = [])
    {
        // The purge writes, so a limit on the read connection would bound nothing.
        if ($useReadPdo && preg_match('/@@session|current_setting/', $query) === 1) {
            throw new LogicException('Session settings belong to the write connection.');
        }

        return parent::select($query, $bindings, $useReadPdo, $fetchUsing);
    }

    protected function runQueryCallback($query, $bindings, Closure $callback)
    {
        return RecordedStatements::answer($query);
    }
}

/** Records the session changes, which bypass Laravel's query events and hooks. */
final class RecordingPdo extends PDO
{
    public function exec(string $statement): int|false
    {
        // Laravel also begins its SQLite transactions this way.
        if (preg_match('/^(set session|select set_config)/', $statement) !== 1) {
            return parent::exec($statement);
        }

        RecordedStatements::answer($statement);

        return 0;
    }
}

function recordedConnection(string $driver): Connection
{
    RecordedStatements::$queries = [];
    RecordedStatements::$refusals = [];
    $pdo = new RecordingPdo('sqlite::memory:');
    $connection = match ($driver) {
        'mysql' => new class($pdo) extends MySqlConnection
        {
            use RecordsStatements;
        },
        'mariadb' => new class($pdo) extends MariaDbConnection
        {
            use RecordsStatements;
        },
        'pgsql' => new class($pdo) extends PostgresConnection
        {
            use RecordsStatements;
        },
        default => new class($pdo) extends SQLiteConnection
        {
            use RecordsStatements;
        },
    };

    return $connection->setReconnector(fn (Connection $lost) => $lost->setPdo(new RecordingPdo('sqlite::memory:')));
}

function limitsFor(Connection $connection, ?int $lockTimeout = 5, ?int $statementTimeout = 10, int $secondsLeft = 60): RetentionStatementLimitService
{
    return new RetentionStatementLimitService($connection, 'activity_log', hrtime(true) + $secondsLeft * 1_000_000_000, $lockTimeout, $statementTimeout);
}

/** @return array{read: string, limit: string, restore: string, activity: string} */
function sessionStatements(string $driver): array
{
    return match ($driver) {
        'mysql' => [
            'read' => 'select @@session.innodb_lock_wait_timeout as innodb_lock_wait_timeout, @@session.lock_wait_timeout as lock_wait_timeout, @@session.max_execution_time as max_execution_time',
            'limit' => 'set session innodb_lock_wait_timeout = 5, session lock_wait_timeout = 5, session max_execution_time = 10000',
            'restore' => 'set session innodb_lock_wait_timeout = 50, session lock_wait_timeout = 86400, session max_execution_time = 0',
            'activity' => 'select * from `activity_log`',
        ],
        'mariadb' => [
            'read' => 'select @@session.innodb_lock_wait_timeout as innodb_lock_wait_timeout, @@session.lock_wait_timeout as lock_wait_timeout, @@session.max_statement_time as max_statement_time',
            'limit' => 'set session innodb_lock_wait_timeout = 5, session lock_wait_timeout = 5, session max_statement_time = 10',
            'restore' => 'set session innodb_lock_wait_timeout = 50, session lock_wait_timeout = 86400, session max_statement_time = 0.000000',
            'activity' => 'select * from `activity_log`',
        ],
        default => [
            'read' => "select current_setting('lock_timeout') as lock_timeout, current_setting('statement_timeout') as statement_timeout",
            'limit' => "select set_config('lock_timeout', '5s', false), set_config('statement_timeout', '10s', false)",
            'restore' => "select set_config('lock_timeout', '0', false), set_config('statement_timeout', '1min', false)",
            'activity' => 'select * from "activity_log"',
        ],
    };
}

it('limits only activity statements and restores the session before any other one', function (string $driver): void {
    $connection = recordedConnection($driver);
    ['read' => $read, 'limit' => $limit, 'restore' => $restore, 'activity' => $activity] = sessionStatements($driver);

    $result = limitsFor($connection)->run(function () use ($connection): string {
        $connection->table('cache_locks')->get();
        $connection->table('activity_log')->get();
        $connection->table('activity_log')->get();
        $connection->table('cache_locks')->get();
        $connection->table('activity_log')->get();

        return 'finished';
    });
    $lock = str_replace('activity_log', 'cache_locks', $activity);

    expect($result)->toBe('finished')
        ->and(RecordedStatements::$queries)->toBe([$lock, $read, $limit, $activity, $activity, $restore, $lock, $read, $limit, $activity, $restore]);

    // The hook cannot be unregistered: it must leave later work alone.
    RecordedStatements::$queries = [];
    $connection->table('cache_locks')->get();
    $connection->table('activity_log')->get();
    expect(RecordedStatements::$queries)->toBe([$lock, $activity]);
})->with(['mysql', 'mariadb', 'pgsql']);

it('recognises only statements on the exact audit tables', function (string $statement, bool $isActivityStatement): void {
    $connection = recordedConnection('pgsql');
    limitsFor($connection)->run(fn () => $connection->select($statement));

    expect(in_array(sessionStatements('pgsql')['limit'], RecordedStatements::$queries, true))->toBe($isActivityStatement);
})->with([
    ['DELETE FROM "activity_log" where "id" in (1)', true],
    ['insert into "activity_log" ("id") values (1)', true],
    ['update "activity_log" set "id" = 1', true],
    ['select 1 from "users" JOIN "activity_log" on true', true],
    ['insert into "audit_chain_evidence" ("first_position") values (1)', true],
    ['delete from "audit_chain_evidence_locks"', false],
    ['delete from "activity_log_locks"', false],
    ['delete from "ACTIVITY_LOG"', false],
    ['delete from "activity_log"."locks"', false],
    ['select "activity_log" from "users"', false],
    ['select 1 as notfrom "activity_log"', false],
]);

it('applies each session limit on its own', function (string $driver, ?int $lockTimeout, ?int $statementTimeout, string $limit): void {
    $connection = recordedConnection($driver);
    limitsFor($connection, $lockTimeout, $statementTimeout)->run(fn () => $connection->table('activity_log')->get());

    expect(RecordedStatements::$queries[1])->toBe($limit);
})->with([
    ['mysql', 3, null, 'set session innodb_lock_wait_timeout = 3, session lock_wait_timeout = 3'],
    ['mysql', null, 7, 'set session max_execution_time = 7000'],
    ['mariadb', null, 7, 'set session max_statement_time = 7'],
    ['pgsql', 3, null, "select set_config('lock_timeout', '3s', false)"],
    ['pgsql', null, 7, "select set_config('statement_timeout', '7s', false)"],
]);

it('leaves the session alone without limits, on SQLite and in a transaction of the caller', function (): void {
    foreach ([[recordedConnection('mysql'), null, null], [recordedConnection('sqlite'), 5, 10]] as [$connection, $lockTimeout, $statementTimeout]) {
        RecordedStatements::$queries = [];
        limitsFor($connection, $lockTimeout, $statementTimeout)->run(fn () => $connection->table('activity_log')->get());
        expect(RecordedStatements::$queries)->toHaveCount(1);
    }

    $connection = recordedConnection('pgsql');
    $connection->beginTransaction();
    limitsFor($connection)->run(fn () => $connection->table('activity_log')->get());
    expect(RecordedStatements::$queries)->toBe([sessionStatements('pgsql')['activity']]);
});

it('refuses to start an activity statement past an enforced deadline and still runs others', function (): void {
    $connection = recordedConnection('mysql');
    $limits = limitsFor($connection, secondsLeft: 0);
    ['read' => $read, 'limit' => $limit, 'restore' => $restore, 'activity' => $activity] = sessionStatements('mysql');

    expect(fn () => $limits->run(function () use ($connection, $limits): void {
        $connection->table('activity_log')->get();
        $limits->enforceDeadline();
        $connection->table('cache_locks')->get();
        $connection->table('activity_log')->get();
    }))->toThrow(RetentionDeadlineException::class, 'The activity purge reached its time budget.')
        // The statement before the deadline was enforced still had its session limits.
        ->and(RecordedStatements::$queries)->toBe([$read, $limit, $activity, $restore, 'select * from `cache_locks`', $read, $limit, $restore]);
});

it('restores the session when the work fails or when applying the limits fails', function (string $refused): void {
    $connection = recordedConnection('mysql');
    RecordedStatements::$refusals = [$refused => 1];

    expect(fn () => limitsFor($connection)->run(fn () => $connection->table('activity_log')->get()))
        ->toThrow(QueryException::class, 'Simulated refusal.')
        ->and(end(RecordedStatements::$queries))->toBe(sessionStatements('mysql')['restore']);
})->with(['from `activity_log`', 'session max_execution_time = 10000']);

it('drops a session it cannot restore and keeps the first error, even if reporting fails', function (): void {
    $connection = recordedConnection('mysql');
    $original = $connection->getPdo();
    RecordedStatements::$refusals = ['from `activity_log`' => 1, 'max_execution_time = 0' => 1];
    Exceptions::fake();
    Exceptions::shouldReceive('report')->atLeast()->once()->andThrow(new RuntimeException('Simulated reporting failure.'));

    expect(fn () => limitsFor($connection)->run(fn () => $connection->table('activity_log')->get()))
        ->toThrow(QueryException::class, 'from `activity_log`');

    $connection->reconnectIfMissingConnection();
    expect($connection->getPdo())->not->toBe($original);
});

it('continues on a new session when the limits cannot be lifted between statements', function (): void {
    Exceptions::fake();
    $connection = recordedConnection('mysql');
    $original = $connection->getPdo();
    RecordedStatements::$refusals = ['max_execution_time = 0' => 1];

    limitsFor($connection)->run(function () use ($connection): void {
        $connection->table('activity_log')->get();
        $connection->table('cache_locks')->get();
        $connection->table('cache_locks')->get();
    });

    expect($connection->getPdo())->not->toBe($original)
        ->and(array_count_values(RecordedStatements::$queries)['select * from `cache_locks`'])->toBe(2)
        // Refused once between the statements, then set again at the end of the run.
        ->and(array_count_values(RecordedStatements::$queries)[sessionStatements('mysql')['restore']])->toBe(2);
    Exceptions::assertReportedCount(1);
});

it('rolls back its own transaction instead of dropping the session inside it', function (): void {
    Exceptions::fake();
    $connection = recordedConnection('mysql');
    $original = $connection->getPdo();
    RecordedStatements::$refusals = ['max_execution_time = 0' => 1];

    expect(fn () => limitsFor($connection)->run(fn () => $connection->transaction(function () use ($connection): void {
        $connection->table('activity_log')->get();
        $connection->table('cache_locks')->get();
    })))->toThrow(QueryException::class, 'max_execution_time = 0');

    expect($connection->getPdo())->toBe($original)
        ->and($connection->transactionLevel())->toBe(0)
        ->and(RecordedStatements::$queries)->not->toContain('select * from `cache_locks`')
        ->and(end(RecordedStatements::$queries))->toBe(sessionStatements('mysql')['restore']);
    Exceptions::assertNothingReported();
});

it('keeps the limits away from query listeners on the same connection', function (): void {
    $connection = recordedConnection('mysql');
    ['read' => $read, 'limit' => $limit, 'restore' => $restore, 'activity' => $activity] = sessionStatements('mysql');
    $connection->setEventDispatcher(app('events'));
    $isListening = false;
    $connection->listen(function () use ($connection, &$isListening): void {
        if (! $isListening) {
            $isListening = true;
            $connection->statement('insert into `query_log`');
            $isListening = false;
        }
    });

    limitsFor($connection)->run(fn () => $connection->table('activity_log')->get());

    // The listener runs after the read of the settings and after the statement, never between limit and restore.
    expect(RecordedStatements::$queries)->toBe([$read, 'insert into `query_log`', $limit, $activity, $restore, 'insert into `query_log`', $restore]);
});

it('counts the time the session change takes toward the deadline', function (): void {
    $connection = recordedConnection('mysql');
    $connection->setEventDispatcher(app('events'));
    $connection->listen(fn () => PurgeClock::advance(seconds: 60));
    $limits = limitsFor($connection);
    $limits->enforceDeadline();

    expect(fn () => $limits->run(fn () => $connection->table('activity_log')->get()))->toThrow(RetentionDeadlineException::class)
        ->and(RecordedStatements::$queries)->not->toContain(sessionStatements('mysql')['activity'])
        ->and(end(RecordedStatements::$queries))->toBe(sessionStatements('mysql')['restore']);
});

it('detects the engine again after the connection was dropped', function (): void {
    $connection = recordedConnection('mysql');
    $connection->disconnect();
    limitsFor($connection)->run(fn () => $connection->table('activity_log')->get());

    expect(RecordedStatements::$queries[1])->toBe(sessionStatements('mysql')['limit']);
});

it('reads one snapshot, except in a transaction of the caller', function (string $driver, array $statements): void {
    $connection = recordedConnection($driver);
    $read = fn (): int => $connection->transactionLevel();

    expect(AuditSnapshotService::read($connection, $read))->toBe(1)
        ->and(RecordedStatements::$queries)->toBe($statements)
        ->and($connection->transactionLevel())->toBe(0);

    RecordedStatements::$queries = [];
    $connection->beginTransaction();
    expect(AuditSnapshotService::read($connection, $read))->toBe(2)
        ->and(RecordedStatements::$queries)->not->toContain('set transaction isolation level repeatable read');
})->with([
    ['mysql', ['set transaction isolation level repeatable read']],
    ['pgsql', ['set transaction isolation level repeatable read']],
    ['sqlite', []],
]);

it('sets the isolation level where each engine expects it', function (string $driver, int $transactionLevel): void {
    $connection = recordedConnection($driver);
    $levels = [];
    $connection->beforeExecuting(function () use ($connection, &$levels): void {
        $levels[] = $connection->transactionLevel();
    });
    AuditSnapshotService::read($connection, fn (): bool => true);

    expect($levels)->toBe([$transactionLevel]);
})->with([['mysql', 0], ['pgsql', 1]]);

it('reports a failed cleanup without throwing', function (): void {
    Exceptions::fake();
    RetentionStatementLimitService::withoutMasking(fn () => throw new RuntimeException('Simulated cleanup failure.'));

    Exceptions::assertReported(fn (RuntimeException $failure): bool => $failure->getMessage() === 'Simulated cleanup failure.');
});
