<?php

declare(strict_types=1);

use Illuminate\Cache\ApcStore;
use Illuminate\Cache\ApcWrapper;
use Illuminate\Cache\MemoizedStore;
use Illuminate\Console\Scheduling\Event as ScheduledEvent;
use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Cache\Lock;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Cache\Repository as CacheRepository;
use Illuminate\Contracts\Cache\Store;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Qiick\Audit\Actions\CleanActivityLogAction;
use Qiick\Audit\Data\RetentionPurgeResultData;
use Qiick\Audit\Services\RetentionPurgeService;

/*
 * The lock serialises the two purge entry points. Other database writes can
 * still race with a purge, so the delete must reapply its eligibility guards.
 */

uses(DatabaseMigrations::class);

beforeEach(function (): void {
    $this->travelTo(now('UTC')->setDate(2026, 11, 25)->setTime(12, 0));
    config()->set('audit.retention.keep_latest', 0);
    config()->set('audit.prune.chunk_size', 3);
});

function insertConcurrencyRow(string $logName, int $ageInDays): int
{
    return (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'log_name' => $logName,
        'description' => "{$logName} {$ageInDays}",
        'created_at' => now('UTC')->subDays($ageInDays),
    ]);
}

it('rejects an unsafe retention cache before deleting rows and still allows a preview', function (string $driver): void {
    config()->set('cache.default', 'audit-test-store');
    config()->set('cache.stores.audit-test-store', ['driver' => $driver]);
    $expired = insertConcurrencyRow('projects', 500);
    $purger = RetentionPurgeService::fromConfig(config());

    expect($purger->purge(365, isDryRun: true))->toEqual(new RetentionPurgeResultData(1, 0, false, []))
        ->and(fn () => $purger->purge(365))->toThrow(InvalidArgumentException::class, 'Set cache.default');

    $this->assertDatabaseHas('activity_log', ['id' => $expired]);
})->with(['null', 'array', 'apc']);

it('rejects wrapped unsafe locks in the deploy check and before a live purge', function (Closure $configureStore, string $reason): void {
    $configureStore();
    $expired = insertConcurrencyRow('projects', 500);

    $this->artisan('audit:check')
        ->expectsOutputToContain("{$reason}. Set cache.default")
        ->assertFailed();
    expect(fn () => RetentionPurgeService::fromConfig(config())->purge(365))
        ->toThrow(InvalidArgumentException::class, "{$reason}. Set cache.default");

    $this->assertDatabaseHas('activity_log', ['id' => $expired]);
})->with([
    'failover with array primary' => [fn () => useRetentionCacheFailover(['array', 'file']), 'only within one process'],
    'failover with null primary' => [fn () => useRetentionCacheFailover(['null', 'file']), 'does not hold locks'],
    'failover with null fallback' => [fn () => useRetentionCacheFailover(['file', 'null']), 'does not hold locks'],
    'failover with array fallback' => [fn () => useRetentionCacheFailover(['file', 'array']), 'only within one process'],
    'failover with a lockless fallback' => [fn () => useRetentionCacheFailover(['file', 'apc']), 'does not provide a lock() method'],
    'empty failover' => [fn () => useRetentionCacheFailover([]), 'has no backing stores'],
    'circular failover' => [fn () => useRetentionCacheFailover(['file', 'audit-failover']), 'form a cycle'],
    'memoized array' => [fn () => useWrappedRetentionCache(fn () => Cache::memo('array')), 'only within one process'],
    'memoized APC' => [fn () => useWrappedRetentionCache(fn () => Cache::memo('apc')), 'does not provide a lock() method'],
    'memoized custom store with a lock method but no LockProvider' => [function (): void {
        useWrappedRetentionCache(function (): CacheRepository {
            $store = new class(new ApcWrapper) extends ApcStore
            {
                public function lock(string $name, int $seconds = 0): Lock
                {
                    return Cache::store('file')->lock($name, $seconds);
                }
            };

            return Cache::repository(new MemoizedStore('audit-custom', Cache::repository($store)));
        });
    }, 'requires a backing store that implements LockProvider'],
    'memoized failover with array fallback' => [function (): void {
        useRetentionCacheFailover(['file', 'array']);
        useWrappedRetentionCache(fn () => Cache::memo('audit-failover'));
    }, 'only within one process'],
    'custom store returning an array lock' => [fn () => useRetentionCacheReturningLockFrom('array'), 'only within one process'],
    'custom store returning a no-op lock' => [fn () => useRetentionCacheReturningLockFrom('null'), 'does not hold locks'],
]);

it('allows supported wrappers and checks independently of a held purge lock', function (): void {
    useRetentionCacheFailover(['file']);
    useWrappedRetentionCache(fn () => Cache::memo('audit-failover'));
    $expired = insertConcurrencyRow('projects', 500);
    $purger = RetentionPurgeService::fromConfig(config());
    $lock = RetentionPurgeService::retentionLock();

    expect($lock->get())->toBeTrue();

    try {
        $this->artisan('audit:check')->assertSuccessful();
        expect(fn () => $purger->purge(365))->toThrow(LockTimeoutException::class);
    } finally {
        $lock->release();
    }

    expect($purger->purge(365))->toEqual(new RetentionPurgeResultData(1, 0, false, []));
    $this->assertDatabaseMissing('activity_log', ['id' => $expired]);
});

/** @param list<string> $stores */
function useRetentionCacheFailover(array $stores): void
{
    config()->set('cache.stores.apc', ['driver' => 'apc']);
    config()->set('cache.stores.audit-failover', ['driver' => 'failover', 'stores' => $stores]);
    config()->set('cache.default', 'audit-failover');
}

/** @param Closure(): CacheRepository $makeRepository */
function useWrappedRetentionCache(Closure $makeRepository): void
{
    config()->set('cache.stores.apc', ['driver' => 'apc']);
    Cache::extend('audit-wrapped', $makeRepository);
    config()->set('cache.stores.audit-wrapped', ['driver' => 'audit-wrapped']);
    config()->set('cache.default', 'audit-wrapped');
}

function useRetentionCacheReturningLockFrom(string $driver): void
{
    useWrappedRetentionCache(function () use ($driver): CacheRepository {
        $store = Mockery::mock(Store::class, LockProvider::class);
        $store->shouldReceive('lock')->andReturn(Cache::store($driver)->lock('audit-test-lock', 1));

        return Cache::repository($store);
    });
}

/**
 * Runs $interleave once, right after the first purge has read its first
 * chunk of ids and before it deletes them.
 */
function afterFirstIdSelect(Closure $interleave): void
{
    $hasInterleaved = false;

    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasInterleaved, $interleave): void {
        if ($hasInterleaved || ! str_contains($query->sql, 'order by') || ! str_contains($query->sql, 'activity_log')) {
            return;
        }

        $hasInterleaved = true;
        $interleave();
    });
}

it('holds one lock across the cap count and candidate read for audit prune and a named Spatie clean', function (): void {
    config()->set('audit.retention.max_rows', 3);
    config()->set('audit.retention.logs.projects', ['max_age_days' => 500, 'max_rows' => 3]);
    $kept = [];

    foreach (range(380, 385) as $age) {
        $id = insertConcurrencyRow('projects', $age);

        if ($age <= 382) {
            $kept[] = $id;
        }
    }

    $hasInterleaved = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasInterleaved): void {
        if ($hasInterleaved || ! str_contains($query->sql, 'count(*)') || ! str_contains($query->sql, 'activity_log')) {
            return;
        }

        $hasInterleaved = true;
        expect(fn () => app(CleanActivityLogAction::class)->execute(365, 'projects'))
            ->toThrow(LockTimeoutException::class, 'An audit purge is already running.');
    });

    $this->artisan('audit:prune')->expectsOutput('Purged 3 general rows and 0 security rows.')->assertSuccessful();

    expect($hasInterleaved)->toBeTrue()
        ->and(app(CleanActivityLogAction::class)->execute(365, 'projects'))->toBe(0)
        ->and(DB::table('activity_log')->orderBy('id')->pluck('id')->map(fn (mixed $id): int => (int) $id)->all())->toBe($kept);
});

it('fails a capped live clean in an existing transaction while allowing a dry run', function (): void {
    config()->set('audit.retention.max_rows', 1);
    config()->set('audit.retention.logs.projects', ['max_age_days' => 500]);
    insertConcurrencyRow('projects', 380);
    insertConcurrencyRow('projects', 390);
    $purger = RetentionPurgeService::fromConfig(config());

    DB::transaction(function () use ($purger): void {
        expect(fn () => $purger->purge(365))->toThrow(LogicException::class, 'Run live audit pruning with a row cap outside an existing audit database transaction.')
            ->and($purger->purge(365, isDryRun: true))->toEqual(new RetentionPurgeResultData(1, 0, false, []));
    });

    expect(DB::table('activity_log')->count())->toBe(2);
});

it('checks only the caps applicable to the live purge scope inside a transaction', function (): void {
    config()->set('audit.retention.logs.projects', ['max_rows' => 1]);
    $purger = RetentionPurgeService::fromConfig(config());

    DB::transaction(function () use ($purger): void {
        expect(fn () => $purger->purge(365))->toThrow(LogicException::class, 'outside an existing audit database transaction')
            ->and(fn () => $purger->purge(365, ' Projects '))->toThrow(LogicException::class, 'outside an existing audit database transaction')
            ->and($purger->purge(365, 'auth'))->toEqual(new RetentionPurgeResultData(0, 0, false, []));
    });
});

it('allows a preview and reports contention for a manual prune while Spatie holds the lock', function (): void {
    insertConcurrencyRow('default', 400);

    afterFirstIdSelect(function (): void {
        expect(Artisan::call('audit:prune'))->toBe(1)
            ->and(Artisan::output())->toContain('An audit purge is already running.')
            ->and(Artisan::call('audit:prune', ['--dry-run' => true]))->toBe(0)
            ->and(Artisan::output())->toContain('Would purge 1 general rows');
    });

    expect(app(CleanActivityLogAction::class)->execute(365))->toBe(1)
        ->and(DB::table('activity_log')->count())->toBe(0);
});

it('releases the purge lock when the query fails', function (): void {
    insertConcurrencyRow('default', 400);

    afterFirstIdSelect(fn () => throw new RuntimeException('Simulated read failure.'));
    $purger = RetentionPurgeService::fromConfig(config());

    expect(fn () => $purger->purge(365))->toThrow(RuntimeException::class, 'Simulated read failure.')
        ->and($purger->purge(365))->toEqual(new RetentionPurgeResultData(1, 0, false, []));
});

it('deletes each eligible row once when a second age-only purge is started', function (): void {
    $oldRows = [];

    foreach (range(1, 7) as $row) {
        $oldRows[] = insertConcurrencyRow('default', 400);
    }

    $youngRows = [insertConcurrencyRow('default', 10), insertConcurrencyRow('auth', 400)];
    afterFirstIdSelect(function (): void {
        expect(fn () => RetentionPurgeService::fromConfig(config())->purge(365))->toThrow(LockTimeoutException::class);
    });

    $firstPurge = RetentionPurgeService::fromConfig(config())->purge(365);

    expect(DB::table('activity_log')->orderBy('id')->pluck('id')->map(fn (mixed $id): int => (int) $id)->all())->toBe($youngRows)
        ->and($firstPurge)->toEqual(new RetentionPurgeResultData(count($oldRows), 0, false, []));
});

it('never deletes a row that is no longer past its floor when the delete runs', function (): void {
    $rowMadeYoung = insertConcurrencyRow('default', 400);
    $oldRow = insertConcurrencyRow('default', 400);

    afterFirstIdSelect(function () use ($rowMadeYoung): void {
        DB::table('activity_log')->where('id', $rowMadeYoung)->update(['created_at' => now('UTC')]);
    });

    $purge = RetentionPurgeService::fromConfig(config())->purge(365);

    expect($purge->generalRows)->toBe(1)
        ->and(DB::table('activity_log')->pluck('id')->map(fn (mixed $id): int => (int) $id)->all())->toBe([$rowMadeYoung])
        ->and(DB::table('activity_log')->where('id', $oldRow)->exists())->toBeFalse();
});

it('schedules the purge on one server and without overlapping runs', function (): void {
    $purgeEvent = collect(app(Schedule::class)->events())
        ->first(fn (ScheduledEvent $event): bool => str_contains((string) $event->command, 'audit:prune'));

    expect($purgeEvent)->not->toBeNull()
        ->and($purgeEvent->withoutOverlapping)->toBeTrue()
        ->and($purgeEvent->onOneServer)->toBeTrue();
});

it('reads the ids to delete from the write connection, so a stale replica cannot stall the purge (Codex review)', function (): void {
    $readerPath = tempnam(sys_get_temp_dir(), 'audit-reader');
    $writerPath = tempnam(sys_get_temp_dir(), 'audit-writer');
    config()->set('database.connections.split', [
        'driver' => 'sqlite',
        'read' => ['database' => $readerPath],
        'write' => ['database' => $writerPath],
        'sticky' => false,
        'prefix' => '',
    ]);

    // The replica still holds rows the writer has already deleted.
    foreach (['reader' => $readerPath, 'writer' => $writerPath] as $endpoint => $path) {
        config()->set("database.connections.split_{$endpoint}", ['driver' => 'sqlite', 'database' => $path, 'prefix' => '']);
        DB::usingConnection("split_{$endpoint}", function (): void {
            $migration = require __DIR__.'/../../database/migrations/2026_11_24_000000_create_activity_log_table.php';
            $migration->up();
            $evidenceMigration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
            $evidenceMigration->up();
        });
    }

    foreach (range(1, 4) as $row) {
        DB::connection('split_reader')->table('activity_log')->insert(['public_id' => (string) Str::uuid7(), 'log_name' => 'default', 'description' => 'Replica row', 'created_at' => now('UTC')->subDays(400)]);
    }

    DB::connection('split_writer')->table('activity_log')->insert(['public_id' => (string) Str::uuid7(), 'log_name' => 'default', 'description' => 'Writer row', 'created_at' => now('UTC')->subDays(400)]);

    $selects = 0;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$selects): void {
        if ($query->connectionName === 'split' && str_starts_with(strtolower($query->sql), 'select') && ++$selects > 10) {
            throw new RuntimeException('The purge kept reading rows that were already deleted.');
        }
    });

    $defaultConnection = DB::getDefaultConnection();
    DB::setDefaultConnection('split');

    try {
        $purge = RetentionPurgeService::fromConfig(config())->purge(365);
    } finally {
        DB::setDefaultConnection($defaultConnection);
        @unlink($readerPath);
        @unlink($writerPath);
    }

    expect($purge->generalRows)->toBe(1)
        ->and(DB::connection('split_writer')->table('activity_log')->count())->toBe(0);
});

it('honours both floors and finishes when two sessions purge the same rows (Codex review)', function (): void {
    if (DB::getDriverName() === 'sqlite') {
        $this->markTestSkipped('Needs two sessions on a server engine.');
    }

    $defaultConnection = DB::getDefaultConnection();
    config()->set('database.connections.second_session', config("database.connections.{$defaultConnection}"));
    DB::purge('second_session');

    $generalOld = [];
    $securityOld = [];

    foreach (range(1, 7) as $row) {
        $generalOld[] = insertConcurrencyRow('default', 400);
        $securityOld[] = insertConcurrencyRow('auth', 800);
    }

    $kept = [insertConcurrencyRow('default', 10), insertConcurrencyRow('auth', 400), insertConcurrencyRow('security', 700)];
    $hasInterleaved = false;

    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasInterleaved, $defaultConnection): void {
        if ($hasInterleaved || $query->connectionName !== $defaultConnection || ! str_contains($query->sql, 'order by')) {
            return;
        }

        $hasInterleaved = true;

        // A separate audit connection still uses the same application lock.
        DB::setDefaultConnection('second_session');

        try {
            expect(fn () => RetentionPurgeService::fromConfig(config())->purge(365))->toThrow(LockTimeoutException::class);
        } finally {
            DB::setDefaultConnection($defaultConnection);
        }
    });

    $firstSession = RetentionPurgeService::fromConfig(config())->purge(365);

    expect(DB::table('activity_log')->orderBy('id')->pluck('id')->map(fn (mixed $id): int => (int) $id)->all())->toBe($kept)
        ->and($hasInterleaved)->toBeTrue()
        ->and($firstSession)->toEqual(new RetentionPurgeResultData(count($generalOld), count($securityOld), false, []));
});

it('finishes when the purge runs inside a repeatable-read transaction and another session deletes its rows (Codex r2)', function (): void {
    // InnoDB consistent reads: the snapshot keeps showing rows another session
    // deleted, while the delete sees they are gone. PostgreSQL raises a
    // serialization error in that case instead, and SQLite has one writer.
    if (! in_array(DB::getDriverName(), ['mysql', 'mariadb'], true)) {
        $this->markTestSkipped('Needs InnoDB repeatable-read snapshots.');
    }

    $defaultConnection = DB::getDefaultConnection();
    config()->set('database.connections.second_session', config("database.connections.{$defaultConnection}"));
    DB::purge('second_session');

    $oldRows = [];

    foreach (range(1, 7) as $row) {
        $oldRows[] = insertConcurrencyRow('default', 400);
        $oldRows[] = insertConcurrencyRow('auth', 800);
    }

    $kept = [insertConcurrencyRow('default', 10), insertConcurrencyRow('auth', 400)];
    $externallyDeleted = 0;
    $selects = 0;

    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$selects, &$externallyDeleted, $defaultConnection, $oldRows): void {
        if ($query->connectionName !== $defaultConnection || ! str_starts_with(strtolower($query->sql), 'select')) {
            return;
        }

        if (++$selects > 20) {
            throw new RuntimeException('The purge kept reading rows its snapshot still shows.');
        }

        if ($selects === 1) {
            // A database writer outside the purge can still change its snapshot.
            $externallyDeleted = DB::connection('second_session')->table('activity_log')->whereIn('id', $oldRows)->delete();
        }
    });

    // A product job calling the clean action inside its own transaction (InnoDB default: REPEATABLE READ).
    DB::statement('SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ');
    $firstSession = DB::transaction(fn (): RetentionPurgeResultData => RetentionPurgeService::fromConfig(config())->purge(365));

    expect($firstSession)->toEqual(new RetentionPurgeResultData(0, 0, false, []))
        ->and($externallyDeleted)->toBe(count($oldRows))
        ->and(DB::table('activity_log')->orderBy('id')->pluck('id')->map(fn (mixed $id): int => (int) $id)->all())->toBe($kept);
});
