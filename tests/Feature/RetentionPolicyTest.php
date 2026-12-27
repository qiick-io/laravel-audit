<?php

declare(strict_types=1);

use Illuminate\Contracts\Cache\Lock;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\Store;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Str;
use Qiick\Audit\Actions\CleanActivityLogAction;
use Qiick\Audit\Audit;
use Qiick\Audit\Events\RetentionCapExceededEvent;
use Qiick\Audit\Laravel\AuditBootChecks;
use Qiick\Audit\Services\ActivityChainService;
use Qiick\Audit\Tests\Support\PurgeClock;
use Random\Engine\Mt19937;
use Random\Randomizer;

uses(DatabaseMigrations::class);

beforeEach(function (): void {
    $this->travelTo(now('UTC')->setDate(2026, 12, 22)->setTime(12, 0));
});

/** @param array<string, mixed> $attributes */
function retentionRow(?string $logName, int $age, array $attributes = []): int
{
    return (int) DB::table('activity_log')->insertGetId(array_replace([
        'public_id' => Str::uuid7()->toString(),
        'log_name' => $logName,
        'description' => 'Retention fixture',
        'created_at' => now('UTC')->subDays($age),
    ], $attributes));
}

/** @return list<int> */
function retainedPolicyIds(): array
{
    return DB::table('activity_log')->orderBy('id')->pluck('id')->map(fn (mixed $id): int => (int) $id)->all();
}

function retentionProgressKey(?string $logName = null): string
{
    return 'qiick:audit:retention-next-pass:'.hash('sha256', serialize([DB::connection()->getDatabaseName(), 'activity_log', $logName]));
}

it('keeps quiet logs by default and exposes the configured defaults to products', function (): void {
    $ids = [retentionRow(null, 900), retentionRow('auth', 800), retentionRow('projects', 500)];

    $this->artisan('audit:prune')->assertSuccessful();

    expect(retainedPolicyIds())->toBe($ids)
        ->and(Audit::retentionPolicy(' Auth '))->toMatchArray([
            'keepLatest' => 10000,
            'maxAgeDays' => 730,
            'minimumAgeDays' => 730,
            'maxRows' => null,
            'totalMaxRows' => null,
        ]);
});

it('applies the default maximum age to unnamed and future logs and respects both floors', function (): void {
    config()->set('audit.retention.max_age_days', 500);
    config()->set('audit.retention.keep_latest', 0);
    config()->set('audit.retention.logs.projects', ['keep_latest' => 0]);
    config()->set('audit.retention.logs.explicit', ['max_age_days' => 400]);
    config()->set('audit.retention.logs.auth', ['keep_latest' => 0]);

    $kept = [];
    foreach ([null, '', 'future', 'projects'] as $name) {
        $kept[] = retentionRow($name, 450);
        retentionRow($name, 501);
    }

    $kept[] = retentionRow('auth', 729);
    retentionRow('auth', 731);
    retentionRow('explicit', 450);

    $this->artisan('audit:prune')->assertSuccessful();

    expect(retainedPolicyIds())->toBe($kept)
        ->and(Audit::retentionPolicy()->maxAgeDays)->toBe(500)
        ->and(Audit::retentionPolicy('auth')->maxAgeDays)->toBe(730)
        ->and(Audit::retentionPolicy('security')->maxAgeDays)->toBe(730);

    config()->set('audit.retention.max_age_days', 900);
    expect(Audit::retentionPolicy('auth')->maxAgeDays)->toBe(900)
        ->and(Audit::retentionPolicy('security')->maxAgeDays)->toBe(900);
});

it('shares the row budget across age and cap passes and resumes at the next run', function (): void {
    config()->set('audit.prune.max_rows_per_run', 2);
    config()->set('audit.prune.chunk_size', 1);
    config()->set('audit.retention', ['keep_latest' => 0, 'max_age_days' => 500, 'max_rows' => 1]);
    retentionRow(null, 510);
    retentionRow('projects', 500);
    $next = retentionRow('projects', 470);
    $kept = retentionRow('projects', 450);

    $preview = Audit::prune(isDryRun: true);
    expect($preview->generalRows)->toBe(2)
        ->and($preview->hasRemainingWork)->toBeTrue()
        ->and(retainedPolicyIds())->toHaveCount(4);

    $this->artisan('audit:prune', ['--dry-run' => true])
        ->expectsOutput('Would purge 2 general rows and 0 security rows.')
        ->expectsOutput('The retention run budget was reached. Eligible work may remain for the next run.')
        ->assertSuccessful();
    expect(retainedPolicyIds())->toHaveCount(4);

    $result = Audit::prune();
    expect($result->generalRows)->toBe(2)
        ->and($result->securityRows)->toBe(0)
        ->and($result->hasRemainingWork)->toBeTrue()
        ->and($result->unmetCaps)->toHaveCount(1)
        ->and($result->unmetCaps[0]->excessRows)->toBe(1)
        ->and(retainedPolicyIds())->toBe([$next, $kept]);

    $resumed = Audit::prune();
    expect($resumed->generalRows)->toBe(1)
        ->and($resumed->hasRemainingWork)->toBeFalse()
        ->and($resumed->unmetCaps)->toBe([])
        ->and(retainedPolicyIds())->toBe([$kept]);
});

it('bounds age pruning across logs and shares the count with security deletions', function (): void {
    config()->set('audit.prune.max_rows_per_run', 1);
    config()->set('audit.retention.keep_latest', 0);
    retentionRow('auth', 800);
    retentionRow('projects', 500);

    $result = Audit::prune();
    expect($result->generalRows + $result->securityRows)->toBe(1)
        ->and($result->hasRemainingWork)->toBeTrue();

    $resumed = Audit::prune();
    expect($resumed->generalRows + $result->generalRows)->toBe(1)
        ->and($resumed->securityRows + $result->securityRows)->toBe(1)
        ->and($resumed->hasRemainingWork)->toBeFalse()
        ->and(retainedPolicyIds())->toBe([]);
});

it('rotates a one-row budget through busy, quiet and table cap passes', function (): void {
    config()->set('audit.prune.max_rows_per_run', 1);
    config()->set('audit.retention', ['keep_latest' => 0, 'max_age_days' => 600, 'max_rows' => 2]);
    $quiet = retentionRow('zzz-quiet', 900);
    $overCap = retentionRow('table-candidate', 550);
    $kept = [retentionRow('table-candidate', 500), retentionRow('table-candidate', 480)];

    foreach (range(1, 3) as $run) {
        retentionRow('aaa-busy', 750 + $run);
        retentionRow('aaa-busy', 700 + $run);

        $result = Audit::prune();
        expect($result->generalRows)->toBe(1)
            ->and($result->hasRemainingWork)->toBeTrue();
    }

    expect(retainedPolicyIds())->toContain(...$kept)->not->toContain($quiet, $overCap);
});

it('reclaims unused shares after quiet logs have had a chance to prune', function (): void {
    config()->set('audit.prune.max_rows_per_run', 3);
    config()->set('audit.retention.keep_latest', 0);
    retentionRow('aaa-busy', 700);
    retentionRow('aaa-busy', 701);
    retentionRow('aaa-busy', 702);
    $kept = retentionRow('zzz-quiet', 300);

    $result = Audit::prune(isDryRun: true);
    expect($result->generalRows)->toBe(3)
        ->and($result->hasRemainingWork)->toBeFalse()
        ->and(retainedPolicyIds())->toHaveCount(4);
    expect(Audit::prune()->generalRows)->toBe(3)
        ->and(retainedPolicyIds())->toBe([$kept]);
});

it('persists and clears the next pass separately for each scope', function (): void {
    config()->set('audit.prune.max_rows_per_run', 1);
    config()->set('audit.retention.keep_latest', 0);
    retentionRow('a', 510);
    $laterA = retentionRow('a', 500);
    retentionRow('b', 910);
    $laterB = retentionRow('b', 900);
    $globalKey = retentionProgressKey();
    $namedKey = retentionProgressKey('b');

    expect(Audit::prune()->hasRemainingWork)->toBeTrue()
        ->and(Cache::get($globalKey))->toBe(1)
        ->and(Cache::get($namedKey))->toBeNull();

    $this->artisan('activitylog:clean', ['log' => 'b', '--force' => true])->assertSuccessful();

    expect(Cache::get($namedKey))->toBe(0)
        ->and(Cache::get($globalKey))->toBe(1)
        ->and(Audit::prune(isDryRun: true)->hasRemainingWork)->toBeTrue()
        ->and(Cache::get($globalKey))->toBe(1)
        ->and(retainedPolicyIds())->toBe([$laterA, $laterB]);

    expect(Audit::prune()->hasRemainingWork)->toBeTrue()
        ->and(retainedPolicyIds())->toBe([$laterA])
        ->and(Cache::get($globalKey))->toBe(0);

    expect(Audit::prune()->hasRemainingWork)->toBeFalse()
        ->and(Cache::get($globalKey))->toBeNull()
        ->and(retainedPolicyIds())->toBe([]);
});

it('starts at the first pass when a stored rotation cursor is invalid', function (mixed $cursor): void {
    config()->set('audit.prune.max_rows_per_run', 1);
    config()->set('audit.retention.keep_latest', 0);
    retentionRow('a', 500);
    $kept = retentionRow('b', 900);
    Cache::put(retentionProgressKey(), $cursor);

    expect(Audit::prune()->hasRemainingWork)->toBeTrue()
        ->and(retainedPolicyIds())->toBe([$kept]);
})->with([-1, 2, '1']);

it('preserves older rows in another log when the pending log cap can satisfy the table cap', function (): void {
    config()->set('audit.prune.max_rows_per_run', 20);
    config()->set('audit.retention', [
        'keep_latest' => 0,
        'max_age_days' => 900,
        'max_rows' => 60,
        'logs' => ['a' => ['max_rows' => 5]],
    ]);

    $logA = [];
    foreach (range(1, 100) as $row) {
        $logA[] = retentionRow('a', 510 - $row);
    }

    $logB = [];
    foreach (range(1, 50) as $row) {
        $logB[] = retentionRow('b', 850 - $row);
    }

    $passes = 0;
    do {
        $result = Audit::prune();
        expect($result->generalRows)->toBeLessThanOrEqual(20);
        $passes++;
    } while ($result->hasRemainingWork && $passes < 20);

    expect($passes)->toBeGreaterThan(1)
        ->and($result->hasRemainingWork)->toBeFalse()
        ->and(retainedPolicyIds())->toBe([...array_slice($logA, -5), ...$logB]);
});

it('applies the table cap even if protected rows keep a log cap over budget', function (): void {
    config()->set('audit.retention', [
        'keep_latest' => 0,
        'max_age_days' => 900,
        'max_rows' => 3,
        'logs' => ['a' => ['max_rows' => 1]],
    ]);

    $held = retentionRow('a', 600, ['retain_until' => now('UTC')->addDay()]);
    $insideFloor = retentionRow('a', 10);
    retentionRow('b', 800);
    $kept = retentionRow('b', 700);

    $result = Audit::prune();

    expect($result->hasRemainingWork)->toBeFalse()
        ->and($result->generalRows)->toBe(1)
        ->and($result->unmetCaps)->toHaveCount(1)
        ->and($result->unmetCaps[0]->logName)->toBe('a')
        ->and(retainedPolicyIds())->toBe([$held, $insideFloor, $kept]);
});

it('retries a deferred table cap once a busy log has used its share', function (): void {
    config()->set('audit.prune.max_rows_per_run', 100);
    config()->set('audit.retention', [
        'keep_latest' => 0,
        'max_age_days' => 900,
        'max_rows' => 40,
        'logs' => ['a' => ['max_rows' => 3]],
    ]);

    foreach (range(1, 3) as $row) {
        retentionRow('a', 500);
    }

    foreach (range(1, 8) as $log) {
        foreach (range(1, 10) as $row) {
            retentionRow("other-{$log}", 750 - $row);
        }
    }

    // Start with the table pass, after the nine age passes and one log cap.
    Cache::put(retentionProgressKey(), 10);

    foreach (range(1, 60) as $day) {
        $this->travel(1)->day();
        foreach (range(1, 15) as $row) {
            retentionRow('a', 500);
        }

        $result = Audit::prune();
        expect($result->generalRows)->toBeLessThanOrEqual(100)
            ->and($result->hasRemainingWork)->toBeFalse()
            ->and(retainedPolicyIds())->toHaveCount(40);
    }
});

it('gives a log cap precedence when both caps exceed their limits by exactly one row', function (): void {
    config()->set('audit.prune.max_rows_per_run', 2);
    config()->set('audit.retention', [
        'keep_latest' => 0,
        'max_age_days' => 900,
        'max_rows' => 4,
        'logs' => ['a' => ['max_rows' => 2]],
    ]);

    retentionRow('a', 500);
    $kept = [retentionRow('a', 490), retentionRow('a', 480), retentionRow('b', 850), retentionRow('b', 810)];
    Cache::put(retentionProgressKey(), 3);

    $result = Audit::prune();

    expect($result->generalRows)->toBe(1)
        ->and($result->hasRemainingWork)->toBeFalse()
        ->and($result->unmetCaps)->toBe([])
        ->and(retainedPolicyIds())->toBe($kept);
});

it('ends with the same rows under a tight budget as under a single large run', function (bool $hasLogCaps, bool $hasTableCap): void {
    foreach ([103, 832, 1107] as $seed) {
        $random = new Randomizer(new Mt19937($seed));
        $fixtures = [];
        $logs = [null, 'a', 'b', 'auth'];
        config()->set('audit.retention', [
            'keep_latest' => $random->getInt(0, 3),
            'max_age_days' => 900,
            'max_rows' => $hasTableCap ? $random->getInt(14, 30) : null,
            'logs' => [
                'a' => ['max_age_days' => 520, 'max_rows' => $hasLogCaps ? $random->getInt(2, 6) : null],
                'auth' => ['max_age_days' => 970, 'max_rows' => $hasLogCaps ? $random->getInt(2, 6) : null],
            ],
        ]);
        foreach (range(1, 52) as $id) {
            $fixtures[] = [
                $logs[$random->getInt(0, 3)],
                $random->getInt(200, 1050),
                [
                    'description' => "fixture {$id}",
                    'retain_until' => $random->getInt(1, 8) === 1 ? now('UTC')->addDay() : null,
                    'is_erasure_record' => $random->getInt(1, 15) === 1,
                ],
            ];
        }

        $loadFixtures = function () use ($fixtures): void {
            DB::table('activity_log')->delete();
            foreach ($fixtures as [$name, $age, $attributes]) {
                retentionRow($name, $age, $attributes);
            }
        };
        $retainedRows = fn (): array => DB::table('activity_log')->orderBy('id')->pluck('description')->all();
        $loadFixtures();
        config()->set('audit.prune.max_rows_per_run', 1000);
        expect(Audit::prune()->hasRemainingWork)->toBeFalse();
        $expected = $retainedRows();

        $loadFixtures();
        $budget = $random->getInt(1, 5);
        config()->set('audit.prune.max_rows_per_run', $budget);
        $passes = 0;
        do {
            $result = Audit::prune();
            expect($result->generalRows + $result->securityRows)->toBeLessThanOrEqual($budget);
            $passes++;
        } while ($result->hasRemainingWork && $passes < 70);

        expect($result->hasRemainingWork)->toBeFalse()
            ->and($retainedRows())->toBe($expected);
    }
})->with([
    'age only' => [false, false],
    'log caps' => [true, false],
    'table cap' => [false, true],
    'log and table caps' => [true, true],
]);

it('reports an unfinished log cap and resumes it on the next run', function (): void {
    config()->set('audit.prune.max_rows_per_run', 1);
    config()->set('audit.retention.keep_latest', 0);
    config()->set('audit.retention.logs.projects', ['max_age_days' => 600, 'max_rows' => 1]);
    retentionRow('projects', 500);
    $next = retentionRow('projects', 450);
    $kept = retentionRow('projects', 400);

    $result = Audit::prune();
    expect($result->generalRows)->toBe(1)
        ->and($result->hasRemainingWork)->toBeTrue()
        ->and($result->unmetCaps)->toHaveCount(1)
        ->and($result->unmetCaps[0]->logName)->toBe('projects')
        ->and($result->unmetCaps[0]->excessRows)->toBe(1)
        ->and(retainedPolicyIds())->toBe([$next, $kept]);

    expect(Audit::prune()->hasRemainingWork)->toBeFalse()
        ->and(retainedPolicyIds())->toBe([$kept]);
});

it('guarantees one batch even when reads consume the time budget and then rotates to the next log', function (string $operation, int $delayOn): void {
    config()->set('audit.prune.max_seconds_per_run', 1);
    config()->set('audit.prune.chunk_size', 1);
    config()->set('audit.retention.keep_latest', 0);
    $oldest = retentionRow('aaa-projects', 510);
    $next = retentionRow('aaa-projects', 500);
    $quiet = retentionRow('zzz-quiet', 900);
    $hasDelayed = false;
    $matched = 0;

    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use ($operation, $delayOn, &$hasDelayed, &$matched): void {
        if ($hasDelayed || ! str_contains($query->sql, 'activity_log') || ! str_contains($query->sql, $operation)) {
            return;
        }

        if ($operation === 'order by' && ! str_contains($query->sql, 'created_at')) {
            return;
        }

        if (++$matched !== $delayOn) {
            return;
        }

        $hasDelayed = true;
        PurgeClock::advance(seconds: 1);
    });

    $result = Audit::prune();
    expect($hasDelayed)->toBeTrue()
        ->and($result->generalRows)->toBe(1)
        ->and($result->hasRemainingWork)->toBeTrue()
        ->and(retainedPolicyIds())->toBe([$next, $quiet])->not->toContain($oldest);

    $resumed = Audit::prune();
    expect($resumed->generalRows)->toBe(2)
        ->and($resumed->hasRemainingWork)->toBeFalse()
        ->and(retainedPolicyIds())->toBe([]);
})->with([
    'log discovery' => ['select distinct', 1],
    'candidate read' => ['order by', 1],
    'later candidate read' => ['order by', 2],
    'delete' => ['delete from', 1],
]);

it('still gives a cap its first delete batch if an empty age query used the time budget', function (): void {
    config()->set('audit.prune.max_seconds_per_run', 1);
    config()->set('audit.prune.chunk_size', 1);
    config()->set('audit.retention', ['keep_latest' => 0, 'max_age_days' => 600, 'max_rows' => 1]);
    retentionRow('projects', 550);
    retentionRow('projects', 500);
    $kept = retentionRow('projects', 450);
    $hasDelayed = false;
    $countQueries = 0;

    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasDelayed, &$countQueries): void {
        if (str_contains($query->sql, 'count(*)')) {
            $countQueries++;
        }

        if (! $hasDelayed && str_contains($query->sql, 'order by') && str_contains($query->sql, 'activity_log')) {
            $hasDelayed = true;
            PurgeClock::advance(seconds: 1);
        }
    });

    $result = Audit::prune();
    expect($countQueries)->toBe(1)
        ->and($result->generalRows)->toBe(1)
        ->and($result->hasRemainingWork)->toBeTrue()
        ->and($result->unmetCaps)->toBe([]);

    expect(Audit::prune()->generalRows)->toBe(1)
        ->and(retainedPolicyIds())->toBe([$kept]);
});

it('counts on when runs fail before they know their passes', function (): void {
    config()->set('audit.retention.keep_latest', 0);
    retentionRow('a', 500);
    Cache::put(retentionProgressKey(), 3);
    $hasFailed = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasFailed): void {
        if (! $hasFailed && str_contains($query->sql, 'select distinct')) {
            $hasFailed = true;

            throw new RuntimeException('Simulated timeout.');
        }
    });

    // One pass only: position 4 wraps around to it at the next run.
    expect(fn () => Audit::prune())->toThrow(RuntimeException::class, 'Simulated timeout.')
        ->and(Cache::get(retentionProgressKey()))->toBe(4)
        ->and(Audit::prune()->generalRows)->toBe(1)
        ->and(Cache::get(retentionProgressKey()))->toBeNull();
});

it('rotates after a failed run, keeps its error and still releases the lock', function (bool $isDryRun): void {
    config()->set('audit.retention.keep_latest', 0);
    retentionRow('a', 500);
    retentionRow('b', 500);
    $hasFailed = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasFailed): void {
        if (! $hasFailed && str_contains($query->sql, 'order by') && str_contains($query->sql, 'limit')) {
            $hasFailed = true;

            throw new RuntimeException('Simulated lock timeout.');
        }
    });

    expect(fn () => Audit::prune($isDryRun))->toThrow(RuntimeException::class, 'Simulated lock timeout.')
        ->and(Cache::get(retentionProgressKey()))->toBe($isDryRun ? null : 1)
        ->and(Audit::prune()->generalRows)->toBe(2);
})->with([false, true]);

it('never replaces the purge error with a failed rotation or lock release', function (): void {
    Exceptions::fake();
    config()->set('audit.retention.keep_latest', 0);
    retentionRow('a', 500);
    $lock = Mockery::mock(Lock::class);
    $lock->shouldReceive('get')->once()->andReturnTrue();
    $lock->shouldReceive('release')->once()->andThrow(new RuntimeException('Simulated release failure.'));
    $store = Mockery::mock(Store::class, LockProvider::class);
    $store->shouldReceive('lock')->andReturn($lock);
    $store->shouldReceive('get')->andReturnNull();
    $store->shouldReceive('forever')->andThrow(new RuntimeException('Simulated cache failure.'));
    Cache::extend('audit-failing', fn () => Cache::repository($store));
    config()->set('cache.stores.audit-failing', ['driver' => 'audit-failing']);
    config()->set('cache.default', 'audit-failing');
    $hasFailed = false;
    Event::listen(QueryExecuted::class, function () use (&$hasFailed): void {
        if (! $hasFailed) {
            $hasFailed = true;

            throw new RuntimeException('Simulated purge failure.');
        }
    });

    expect(fn () => Audit::prune())->toThrow(RuntimeException::class, 'Simulated purge failure.');

    Exceptions::assertReported(fn (RuntimeException $failure): bool => $failure->getMessage() === 'Simulated release failure.');
    Exceptions::assertReported(fn (RuntimeException $failure): bool => $failure->getMessage() === 'Simulated cache failure.');
});

it('lets a cap listener write to the activity log after the time budget', function (): void {
    config()->set('audit.prune.max_seconds_per_run', 1);
    config()->set('audit.retention', ['keep_latest' => 0, 'max_rows' => 1]);
    retentionRow('projects', 10);
    retentionRow('projects', 20);
    Event::listen(RetentionCapExceededEvent::class, function (): void {
        PurgeClock::advance(seconds: 1);
        activity()->log('Over the cap');
    });

    expect(Audit::prune()->hasRemainingWork)->toBeFalse()
        ->and(DB::table('activity_log')->where('description', 'Over the cap')->exists())->toBeTrue();
});

it('defers recounting a cap when checking deletion eligibility uses the remaining time', function (): void {
    config()->set('audit.prune.max_seconds_per_run', 1);
    config()->set('audit.prune.chunk_size', 1);
    config()->set('audit.retention', ['keep_latest' => 0, 'max_age_days' => 600, 'max_rows' => 1]);
    $held = retentionRow('projects', 500);
    retentionRow('projects', 450);
    $hasHeld = false;
    $hasDelayed = false;
    $countQueries = 0;

    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use ($held, &$hasHeld, &$hasDelayed, &$countQueries): void {
        if (str_contains($query->sql, 'count(*)')) {
            $countQueries++;
        }

        if (! $hasHeld && str_contains($query->sql, ' >= ') && str_contains($query->sql, 'order by')) {
            $hasHeld = true;
            DB::table('activity_log')->where('id', $held)->update(['retain_until' => now('UTC')->addDay()]);
        }

        if (! $hasDelayed && str_contains($query->sql, 'chain_position') && str_contains($query->sql, 'retain_until')) {
            $hasDelayed = true;
            PurgeClock::advance(seconds: 1);
        }
    });

    $result = Audit::prune();
    expect($countQueries)->toBe(1)
        ->and($result->generalRows)->toBe(0)
        ->and($result->hasRemainingWork)->toBeTrue()
        ->and($result->unmetCaps)->toBe([]);

    expect(Audit::prune()->generalRows)->toBe(1)
        ->and(retainedPolicyIds())->toBe([$held]);
});

it('ranks timestamps before ids and keeps the larger id on a tie, separately for every log', function (): void {
    config()->set('audit.retention.keep_latest', 1);
    config()->set('audit.retention.logs.projects', ['keep_latest' => 2, 'max_age_days' => 500]);
    $younger = retentionRow('default', 399);
    retentionRow('default', 400);
    $tieWinner = retentionRow('default', 399);
    retentionRow(null, 800);
    $unnamed = retentionRow(null, 799);
    retentionRow('projects', 503);
    $projectsOlder = retentionRow('projects', 504);
    $projectsYoung = retentionRow('projects', 502);
    $projectsCutoff = retentionRow('projects', 500);

    $this->artisan('audit:prune')->assertSuccessful();

    expect(retainedPolicyIds())->toBe([$tieWinner, $unnamed, $projectsYoung, $projectsCutoff])
        ->and(retainedPolicyIds())->not->toContain($younger, $projectsOlder);
});

it('previews age and both caps once and deletes cap candidates oldest first', function (): void {
    config()->set('audit.prune.chunk_size', 1);
    config()->set('audit.retention', [
        'keep_latest' => 1,
        'max_rows' => 3,
        'logs' => [
            'projects' => ['max_age_days' => 500, 'max_rows' => 2],
            'other' => ['max_age_days' => 500],
        ],
    ]);
    $keepProjects = retentionRow('projects', 20);
    retentionRow('projects', 370);
    retentionRow('projects', 450);
    retentionRow('projects', 501);
    $keepOther = retentionRow('other', 20);
    retentionRow('other', 470);
    $keepAuth = retentionRow('auth', 729);
    $before = retainedPolicyIds();

    $this->artisan('audit:prune', ['--dry-run' => true])
        ->expectsOutputToContain('Would purge 4 general rows and 0 security rows')
        ->doesntExpectOutputToContain('above its cap')
        ->assertSuccessful();
    expect(retainedPolicyIds())->toBe($before);

    $this->artisan('audit:prune')
        ->expectsOutputToContain('Purged 4 general rows and 0 security rows')
        ->doesntExpectOutputToContain('above its cap')
        ->assertSuccessful();
    expect(retainedPolicyIds())->toBe([$keepProjects, $keepOther, $keepAuth]);
});

it('uses one oldest-first order across logs for the table cap', function (): void {
    config()->set('audit.retention', [
        'keep_latest' => 0,
        'max_rows' => 3,
        'logs' => [
            'projects' => ['max_age_days' => 500],
            'auth' => ['max_age_days' => 1000],
        ],
    ]);
    $keptProjects = retentionRow('projects', 374);
    retentionRow('auth', 880);
    $keptAuth = retentionRow('auth', 25);
    retentionRow('projects', 400);
    $laterProject = retentionRow('projects', 366);

    $this->artisan('audit:prune')->expectsOutput('Purged 1 general rows and 1 security rows.')->assertSuccessful();

    expect(retainedPolicyIds())->toBe([$keptProjects, $keptAuth, $laterProject]);
});

it('keeps the table cap out of a named Spatie clean', function (): void {
    config()->set('audit.retention', [
        'keep_latest' => 0,
        'max_rows' => 1,
        'logs' => [
            ' Projects ' => ['max_age_days' => 500, 'max_rows' => 1],
            'other' => ['max_age_days' => 500],
        ],
    ]);
    $oldestElsewhere = retentionRow('other', 490);
    retentionRow('projects', 480);
    $youngestInScope = retentionRow('projects', 420);

    $this->artisan('activitylog:clean', ['log' => 'Projects', '--force' => true])
        ->expectsOutputToContain('Deleted 1 record(s)')
        ->assertSuccessful();

    expect(retainedPolicyIds())->toBe([$oldestElsewhere, $youngestInScope])
        ->and(Audit::retentionPolicy('projects'))->toMatchArray([
            'minimumAgeDays' => 365, 'maxAgeDays' => 500, 'maxRows' => 1, 'totalMaxRows' => 1, 'keepLatest' => 0,
        ]);
});

it('defaults omitted nested keys from a partial published policy', function (): void {
    config()->set('audit.retention', ['keep_latest' => 3]);
    expect(Audit::retentionPolicy('auth'))->toMatchArray(['keepLatest' => 3, 'maxRows' => null, 'totalMaxRows' => null]);

    config()->set('audit.retention', ['logs' => ['auth' => ['max_age_days' => 900]]]);

    expect(Audit::retentionPolicy('auth'))->toMatchArray([
        'keepLatest' => 10000, 'minimumAgeDays' => 730, 'maxAgeDays' => 900, 'maxRows' => null, 'totalMaxRows' => null,
    ]);
});

it('reads exact age limits and numeric log names from the policy', function (): void {
    config()->set('audit.retention_days', 1);
    config()->set('audit.retention', [
        'keep_latest' => 0,
        'logs' => ['42' => ['max_age_days' => 3]],
    ]);
    $insideAge = retentionRow('42', 2);
    $exactAge = retentionRow('42', 3);
    retentionRow('42', 4);

    $this->artisan('audit:prune')->assertSuccessful();

    expect(retainedPolicyIds())->toBe([$insideAge, $exactAge]);
});

it('keeps the general floor under cap pressure and honors a longer Spatie cutoff', function (): void {
    config()->set('audit.retention', [
        'keep_latest' => 0,
        'logs' => ['projects' => ['max_age_days' => 500, 'max_rows' => 1]],
    ]);
    $atFloor = retentionRow('projects', 365);
    $insideFloor = retentionRow('projects', 364);
    $withinCallerCutoff = retentionRow('projects', 400);
    $outsideCallerCutoff = retentionRow('projects', 420);

    $this->artisan('activitylog:clean', ['log' => 'projects', '--days' => 410, '--force' => true])->assertSuccessful();
    expect(retainedPolicyIds())->toBe([$atFloor, $insideFloor, $withinCallerCutoff])->not->toContain($outsideCallerCutoff);

    $this->artisan('audit:prune')->expectsOutputToContain('Log projects remains above its cap by 1 rows (cap 1)')->assertSuccessful();
    expect(retainedPolicyIds())->toBe([$atFloor, $insideFloor]);
});

it('previews the table cap after accounting for rows the log cap would remove', function (): void {
    config()->set('audit.retention', [
        'keep_latest' => 1,
        'max_rows' => 2,
        'logs' => [
            'auth' => ['max_age_days' => 1000, 'max_rows' => 2],
            'projects' => ['max_age_days' => 500],
        ],
    ]);
    retentionRow('auth', 880);
    retentionRow('auth', 820);
    $latestAuth = retentionRow('auth', 800);
    retentionRow('projects', 430);
    $latestProject = retentionRow('projects', 30);
    $before = retainedPolicyIds();

    $this->artisan('audit:prune', ['--dry-run' => true])
        ->expectsOutput('Would purge 1 general rows and 2 security rows.')
        ->doesntExpectOutputToContain('above its cap')
        ->assertSuccessful();
    expect(retainedPolicyIds())->toBe($before);

    $this->artisan('audit:prune')->assertSuccessful();
    expect(retainedPolicyIds())->toBe([$latestAuth, $latestProject]);
});

it('warns about unmet caps without deleting the latest rows, held rows, or rows within a floor', function (): void {
    Event::fake([RetentionCapExceededEvent::class]);
    config()->set('audit.retention.keep_latest', 1);
    config()->set('audit.retention.max_rows', 1);
    config()->set('audit.retention.logs.auth', ['max_rows' => 1]);
    $held = retentionRow('auth', 900, ['retain_until' => now('UTC')->addSecond()]);
    $securityFloor = retentionRow('auth', 730);
    $generalFloor = retentionRow('projects', 365);
    $latest = retentionRow('auth', 40);
    retentionRow('auth', 800);

    $this->artisan('audit:prune', ['--dry-run' => true])
        ->expectsOutputToContain('The activity table would remain above its cap by 3 rows (cap 1)')
        ->expectsOutputToContain('Log auth would remain above its cap by 2 rows (cap 1)')
        ->assertSuccessful();
    Event::assertNotDispatched(RetentionCapExceededEvent::class);

    $this->artisan('audit:prune')
        ->expectsOutputToContain('The activity table remains above its cap by 3 rows (cap 1)')
        ->expectsOutputToContain('Log auth remains above its cap by 2 rows (cap 1)')
        ->assertSuccessful();

    expect(retainedPolicyIds())->toBe([$held, $securityFloor, $generalFloor, $latest]);
    Event::assertDispatched(RetentionCapExceededEvent::class, fn ($event): bool => $event->logName === 'auth' && $event->excessRows === 2);
    Event::assertDispatched(RetentionCapExceededEvent::class, fn ($event): bool => $event->logName === null && $event->excessRows === 3);
});

it('leaves capped chains and their retained erasure proofs verifiable', function (): void {
    config()->set('audit.retention', [
        'keep_latest' => 1,
        'max_rows' => 1,
        'logs' => ['projects' => ['max_age_days' => 2000]],
    ]);
    $purged = retentionRow('projects', 400);
    $kept = retentionRow('projects', 30);
    $keptPublicId = DB::table('activity_log')->where('id', $kept)->value('public_id');
    $this->artisan('audit:seal')->assertSuccessful();

    ActivityChainService::recordErasure(DB::connection(), 'activity_log', config(), [$keptPublicId]);
    $proof = (int) DB::table('activity_log')->where('is_erasure_record', true)->value('id');
    $this->travel(731)->days();

    $this->artisan('audit:seal')->assertSuccessful();
    $this->artisan('audit:prune')->assertSuccessful();
    $this->artisan('audit:verify')->expectsOutputToContain('Verified 2 rows; 1 gaps')->assertSuccessful();

    expect(retainedPolicyIds())->toBe([$kept, $proof])->not->toContain($purged);
});

it('recounts the cap and tries the next row when a hold is added during deletion', function (): void {
    config()->set('audit.retention', [
        'keep_latest' => 0,
        'max_rows' => 2,
        'logs' => ['projects' => ['max_age_days' => 500]],
    ]);
    $held = retentionRow('projects', 490);
    retentionRow('projects', 470);
    $withinFloor = retentionRow('projects', 30);
    $hasInterleaved = false;

    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use ($held, &$hasInterleaved): void {
        if ($hasInterleaved || ! str_contains($query->sql, ' >= ') || ! str_contains($query->sql, 'order by')) {
            return;
        }

        $hasInterleaved = true;
        DB::table('activity_log')->where('id', $held)->update(['retain_until' => now('UTC')->addDay()]);
    });

    $this->artisan('audit:prune')
        ->expectsOutput('Purged 1 general rows and 0 security rows.')
        ->doesntExpectOutputToContain('above its cap')
        ->assertSuccessful();

    expect($hasInterleaved)->toBeTrue()
        ->and(retainedPolicyIds())->toBe([$held, $withinFloor]);
});

it('stops cap pruning when a concurrent deletion already satisfies the cap', function (): void {
    config()->set('audit.prune.chunk_size', 1);
    config()->set('audit.retention', ['keep_latest' => 0, 'max_age_days' => 900, 'max_rows' => 2]);
    $removed = retentionRow('projects', 500);
    $kept = [retentionRow('projects', 490), retentionRow('projects', 480)];
    $hasInterleaved = false;

    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use ($removed, &$hasInterleaved): void {
        if ($hasInterleaved || ! str_contains($query->sql, ' >= ') || ! str_contains($query->sql, 'order by')) {
            return;
        }

        $hasInterleaved = true;
        DB::table('activity_log')->where('id', $removed)->delete();
    });

    $result = Audit::prune();

    expect($hasInterleaved)->toBeTrue()
        ->and($result->generalRows)->toBe(0)
        ->and($result->hasRemainingWork)->toBeFalse()
        ->and($result->unmetCaps)->toBe([])
        ->and(retainedPolicyIds())->toBe($kept);
});

it('rejects a caller-supplied age that would overflow the cutoff', function (): void {
    config()->set('audit.retention.keep_latest', 0);
    $recent = retentionRow('auth', 1);

    expect(fn () => app(CleanActivityLogAction::class)->execute(PHP_INT_MAX))
        ->toThrow(InvalidArgumentException::class, 'requested retention age');

    expect(retainedPolicyIds())->toBe([$recent]);
});

it('accepts the largest supported configured age', function (): void {
    config()->set('audit.retention_days', 365000);
    config()->set('audit.security_retention_days', 365000);
    config()->set('audit.retention.logs.auth.max_age_days', 365000);

    expect(Audit::retentionPolicy('auth'))->toMatchArray(['minimumAgeDays' => 365000, 'maxAgeDays' => 365000])
        ->and(app(CleanActivityLogAction::class)->execute(365000, 'auth'))->toBe(0);
});

it('accepts the bounds of the statement limits and no limit at all', function (?int $seconds): void {
    config()->set('audit.prune.lock_timeout_seconds', $seconds);
    config()->set('audit.prune.statement_timeout_seconds', $seconds);

    expect(Audit::prune()->hasRemainingWork)->toBeFalse();
})->with([null, 1, 86399]);

it('rejects invalid values at boot', function (string $key, mixed $value): void {
    config()->set($key, $value);

    expect(fn () => (new AuditBootChecks(config(), false))->assert())
        ->toThrow(InvalidArgumentException::class, $key);
})->with([
    ['audit.retention', null],
    ['audit.retention.keep_latest', -1],
    ['audit.retention.keep_latest', '10'],
    ['audit.retention.max_age_days', 364],
    ['audit.retention.max_age_days', 365001],
    ['audit.retention.max_age_days', '500'],
    ['audit.retention.max_rows', 0],
    ['audit.retention.max_rows', '2500'],
    ['audit.retention.unrecognised', 10],
    ['audit.retention.logs', null],
    ['audit.retention.logs.auth', false],
    ['audit.retention.logs.auth.max_age_days', 729],
    ['audit.retention.logs.auth.max_age_days', 365001],
    ['audit.retention_days', 365001],
    ['audit.security_retention_days', 365001],
    ['audit.retention.logs.auth.keep_latest', null],
    ['audit.retention.logs.auth.keep_latest', -1],
    ['audit.retention.logs.auth.max_rows', -1],
    ['audit.retention.logs.auth.unknown', 1],
    ['audit.retention.logs', ['' => ['keep_latest' => 0]]],
    ['audit.retention.logs', ['Auth' => [], ' auth ' => []]],
    ['audit.security_retention_days', 729],
    ['audit.prune.max_rows_per_run', 0],
    ['audit.prune.max_seconds_per_run', 0],
    ['audit.prune.max_seconds_per_run', 86400],
    ['audit.prune.lock_timeout_seconds', 0],
    ['audit.prune.lock_timeout_seconds', '5'],
    ['audit.prune.lock_timeout_seconds', 86400],
    ['audit.prune.statement_timeout_seconds', 0],
    ['audit.prune.statement_timeout_seconds', 86400],
    ['audit.retention.context_keys', null],
    ['audit.retention.context_keys', ['ip' => 'ip']],
    ['audit.retention.context_keys', ['']],
    ['audit.retention.context_keys', [1]],
    ['audit.retention.context_keys', ['request->ip']],
    ['audit.retention.context_keys', ['ip%']],
    ['audit.retention.context_keys', ['ip', 'api_key_id']],
    ['audit.retention.context_keys', ['api_key_created_by']],
]);
