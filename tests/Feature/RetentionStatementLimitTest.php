<?php

declare(strict_types=1);

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Audit\Audit;
use Qiick\Audit\Services\RetentionStatementLimitService;

/*
 * The session limits on the real engines, with the cache on the connection of
 * the purge: its lock tables have names a looser match would confuse.
 */

uses(DatabaseMigrations::class);

beforeEach(function (): void {
    if (DB::getDriverName() === 'sqlite') {
        $this->markTestSkipped('SQLite has no session limits.');
    }

    config()->set('audit.retention.keep_latest', 0);
    config()->set('audit.prune.lock_timeout_seconds', 1);
    config()->set('cache.default', 'audit-database');
    config()->set('cache.stores.audit-database', [
        'driver' => 'database',
        'table' => 'activity_log_cache',
        'lock_table' => 'activity_log_locks',
        'lock_lottery' => [0, 100],
    ]);
    Schema::dropIfExists('activity_log_cache');
    Schema::dropIfExists('activity_log_locks');
    Schema::create('activity_log_cache', function (Blueprint $table): void {
        $table->string('key')->primary();
        $table->mediumText('value');
        $table->bigInteger('expiration');
    });
    Schema::create('activity_log_locks', function (Blueprint $table): void {
        $table->string('key')->primary();
        $table->string('owner');
        $table->bigInteger('expiration');
    });
});

afterEach(function (): void {
    if (DB::getDriverName() !== 'sqlite') {
        Schema::dropIfExists('activity_log_cache');
        Schema::dropIfExists('activity_log_locks');
    }
});

function limitedRow(string $logName, int $age): int
{
    return (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'log_name' => $logName,
        'description' => 'Limit fixture',
        'properties' => '{"ip":"192.0.2.7"}',
        'created_at' => now('UTC')->subDays($age),
    ]);
}

/** @return array<string, mixed> */
function databaseSessionLimits(string $suffix = ''): array
{
    $isMaria = str_contains((string) DB::connection()->getPdo()->getAttribute(PDO::ATTR_SERVER_VERSION), 'MariaDB');
    $columns = match (true) {
        DB::getDriverName() === 'pgsql' => "current_setting('lock_timeout') as lock_wait, current_setting('statement_timeout') as statement",
        $isMaria => '@@session.innodb_lock_wait_timeout as lock_wait, @@session.max_statement_time as statement',
        default => '@@session.innodb_lock_wait_timeout as lock_wait, @@session.max_execution_time as statement',
    };

    return (array) DB::selectOne("select {$columns}{$suffix}", useReadPdo: false);
}

it('bounds a blocked purge, restores the session, releases the lock and rotates', function (): void {
    $before = databaseSessionLimits();
    $blocked = limitedRow('a', 500);
    limitedRow('b', 500);
    $connectionName = DB::getDefaultConnection();
    config()->set('database.connections.blocking_session', config("database.connections.{$connectionName}"));
    $blocking = DB::connection('blocking_session');
    $blocking->beginTransaction();
    $blocking->table('activity_log')->where('id', $blocked)->lockForUpdate()->get();
    $startedAt = hrtime(true);

    try {
        // Prune now locks the eligible rows to verify the evidence before deleting them.
        expect(fn () => Audit::prune())->toThrow(QueryException::class, 'for update');
    } finally {
        $blocking->rollBack();
        DB::purge('blocking_session');
    }

    expect(hrtime(true) - $startedAt)->toBeLessThan(10_000_000_000)
        ->and(databaseSessionLimits())->toBe($before)
        ->and(DB::table('activity_log_locks')->count())->toBe(0)
        ->and(Cache::get('qiick:audit:retention-next-pass:'.hash('sha256', serialize([DB::connection()->getDatabaseName(), 'activity_log', null]))))->toBe(1)
        ->and(Audit::prune()->generalRows)->toBe(2);
});

it('applies the limits to statements on the activity table and to no other', function (bool $hasProductLimits): void {
    config()->set('audit.retention.keep_latest', 1);
    limitedRow('auth', 900);
    $before = databaseSessionLimits();
    $quotedTable = DB::getQueryGrammar()->wrapTable('activity_log');
    $during = null;
    $isReading = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$during, &$isReading, $quotedTable): void {
        if ($during === null && ! $isReading && str_starts_with($query->sql, 'select distinct')) {
            $isReading = true;
            $during = [databaseSessionLimits(" from {$quotedTable} limit 1"), databaseSessionLimits()];
        }
    });

    // A product can still wrap the purge in its own copy of these limits.
    $productLimits = new RetentionStatementLimitService(DB::connection(), 'activity_log', hrtime(true) + 60_000_000_000, 7, 7);
    $result = $hasProductLimits ? $productLimits->run(fn () => Audit::prune()) : Audit::prune();
    [$limited, $other] = $during;

    expect($result->clearedContextRows)->toBe(1)
        ->and($other)->toBe($before)
        ->and(databaseSessionLimits())->toBe($before)
        ->and((string) $limited['lock_wait'])->toBe(DB::getDriverName() === 'pgsql' ? '1s' : '1')
        ->and((string) $limited['statement'])->toBeIn(['10s', '10000', '10.000000', '10']);
    $this->artisan('audit:verify')->assertSuccessful();
})->with([false, true]);

it('gives the work of a product the same limits, also inside its own steps', function (): void {
    $before = databaseSessionLimits();
    $blocked = limitedRow('a', 900);
    $connectionName = DB::getDefaultConnection();
    config()->set('database.connections.blocking_session', config("database.connections.{$connectionName}"));
    $blocking = DB::connection('blocking_session');
    $blocking->beginTransaction();
    $blocking->table('activity_log')->where('id', $blocked)->lockForUpdate()->get();
    $startedAt = hrtime(true);
    $clear = fn (): int => Audit::withStatementLimits(fn (): int => Audit::clearExpiredContext(DB::table('activity_log'), [$blocked], ['ip']));

    try {
        expect($clear)->toThrow(QueryException::class, 'for update');
    } finally {
        $blocking->rollBack();
        DB::purge('blocking_session');
    }

    expect(hrtime(true) - $startedAt)->toBeLessThan(10_000_000_000)
        ->and(databaseSessionLimits())->toBe($before)
        ->and($clear())->toBe(1)
        ->and(databaseSessionLimits())->toBe($before);
});
