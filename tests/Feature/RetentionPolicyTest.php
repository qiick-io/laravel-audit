<?php

declare(strict_types=1);

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Qiick\Audit\Actions\CleanActivityLogAction;
use Qiick\Audit\Audit;
use Qiick\Audit\Events\RetentionCapExceededEvent;
use Qiick\Audit\Laravel\AuditBootChecks;
use Qiick\Audit\Services\ActivityChainService;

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

it('rejects invalid values at boot', function (string $key, mixed $value): void {
    config()->set($key, $value);

    expect(fn () => (new AuditBootChecks(config(), false))->assert())
        ->toThrow(InvalidArgumentException::class, $key);
})->with([
    ['audit.retention', null],
    ['audit.retention.keep_latest', -1],
    ['audit.retention.keep_latest', '10'],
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
]);
