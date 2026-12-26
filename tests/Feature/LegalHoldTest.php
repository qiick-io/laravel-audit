<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Services\RetentionPurgeService;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;

/*
 * A per-row legal hold (`retain_until`, decision 2026-12-01): the prune and
 * erasure leave a held row exactly as it is until the hold has passed. A
 * hold only lengthens retention; it never shortens a floor.
 */

uses(DatabaseMigrations::class);

const HELD_USER_KEY = '420000';

beforeEach(function (): void {
    $this->travelTo(now('UTC')->setDate(2026, 12, 1)->setTime(12, 0));
    config()->set('audit.retention.keep_latest', 0);
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
    Relation::morphMap(['user' => AuthenticatableRecord::class]);
});

afterEach(function (): void {
    Relation::morphMap([], false);
});

function insertHeldRow(int $ageInDays, ?string $retainUntil): int
{
    return (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'log_name' => 'default',
        'description' => 'ada@example.test signed in',
        'subject_type' => 'user',
        'subject_id' => HELD_USER_KEY,
        'created_at' => now('UTC')->subDays($ageInDays),
        'retain_until' => $retainUntil,
    ]);
}

/** @return list<int> */
function remainingRowIds(): array
{
    return DB::table('activity_log')->orderBy('id')->pluck('id')->map(fn (mixed $id): int => (int) $id)->all();
}

it('keeps a held row past its floor until the hold has passed', function (): void {
    $held = insertHeldRow(400, '2026-12-01 12:00:01');
    $released = insertHeldRow(400, '2026-12-01 12:00:00');
    $lapsed = insertHeldRow(400, '2026-06-01 00:00:00');
    $unheld = insertHeldRow(400, null);

    $dryRun = RetentionPurgeService::fromConfig(config())->purge(365, isDryRun: true);
    $purge = RetentionPurgeService::fromConfig(config())->purge(365);

    expect($dryRun->generalRows)->toBe(3)
        ->and($purge->generalRows)->toBe(3)
        ->and(remainingRowIds())->toBe([$held])
        ->and([$released, $lapsed, $unheld])->each->not->toBeIn(remainingRowIds());
});

it('never shortens the floor: a lapsed hold on a young row keeps it', function (): void {
    $young = insertHeldRow(10, '2026-06-01 00:00:00');

    expect(RetentionPurgeService::fromConfig(config())->purge(365)->generalRows)->toBe(0)
        ->and(remainingRowIds())->toBe([$young]);
});

it('honours a hold set between the purge read and its delete', function (): void {
    $heldMeanwhile = insertHeldRow(400, null);
    $old = insertHeldRow(400, null);
    $hasInterleaved = false;

    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasInterleaved, $heldMeanwhile): void {
        if ($hasInterleaved || ! str_contains($query->sql, 'order by')) {
            return;
        }

        $hasInterleaved = true;
        DB::table('activity_log')->where('id', $heldMeanwhile)->update(['retain_until' => '2027-12-01 00:00:00']);
    });

    expect(RetentionPurgeService::fromConfig(config())->purge(365)->generalRows)->toBe(1)
        ->and(remainingRowIds())->toBe([$heldMeanwhile])
        ->and($old)->not->toBeIn(remainingRowIds());
});

it('leaves a held row unchanged on erasure and counts it as kept, in a dry run too', function (): void {
    $held = insertHeldRow(1, '2026-12-01 12:00:01');
    $released = insertHeldRow(1, '2026-12-01 12:00:00');
    $eraser = app(AuditEraser::class);

    $predicted = $eraser->erase(HELD_USER_KEY, (string) Str::uuid(), AuditEraser::ANONYMISE, identifiers: ['ada@example.test'], dryRun: true);
    $report = $eraser->erase(HELD_USER_KEY, (string) Str::uuid(), AuditEraser::ANONYMISE, identifiers: ['ada@example.test']);

    expect($report->stores['activity_log'])->toBe(['deleted' => 0, 'anonymised' => 1, 'kept' => 2, 'reason' => 'legal_obligation'])
        ->and($predicted->stores)->toBe($report->stores)
        ->and(DB::table('activity_log')->where('id', $held)->first(['description', 'anonymised_at']))
        ->toEqual((object) ['description' => 'ada@example.test signed in', 'anonymised_at' => null])
        ->and(DB::table('activity_log')->where('id', $released)->value('description'))->toBe('erased signed in');
});

it('scrubs a row once its hold has passed when erasure runs again', function (): void {
    $held = insertHeldRow(1, '2026-12-02 00:00:00');
    $eraser = app(AuditEraser::class);
    $eraser->erase(HELD_USER_KEY, (string) Str::uuid(), AuditEraser::ANONYMISE, identifiers: ['ada@example.test']);

    $this->travelTo(now('UTC')->setDate(2026, 12, 2)->setTime(0, 0, 1));

    expect($eraser->erase(HELD_USER_KEY, (string) Str::uuid(), AuditEraser::ANONYMISE, identifiers: ['ada@example.test'])->changed())->toBe(1)
        ->and(DB::table('activity_log')->where('id', $held)->value('description'))->toBe('erased signed in');
});

it('reads the hold from the locked row, so a hold set during the scan is honoured', function (): void {
    $heldMeanwhile = insertHeldRow(1, null);
    $hasInterleaved = false;

    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasInterleaved, $heldMeanwhile): void {
        // After the page read, not after the size query before it.
        if ($hasInterleaved || ! str_starts_with(strtolower($query->sql), 'select') || str_contains($query->sql, 'row_bytes')) {
            return;
        }

        $hasInterleaved = true;
        DB::table('activity_log')->where('id', $heldMeanwhile)->update(['retain_until' => '2027-12-01 00:00:00']);
    });

    app(AuditEraser::class)->erase(HELD_USER_KEY, (string) Str::uuid(), AuditEraser::ANONYMISE, identifiers: ['ada@example.test']);

    expect(DB::table('activity_log')->where('id', $heldMeanwhile)->value('description'))->toBe('ada@example.test signed in');
});

it('lists only the scrubbed rows in the erasure proof, not a held one', function (): void {
    insertHeldRow(1, '2027-12-01 00:00:00');
    $free = insertHeldRow(1, null);

    app(AuditEraser::class)->erase(HELD_USER_KEY, (string) Str::uuid(), AuditEraser::ANONYMISE, identifiers: ['ada@example.test']);

    $proof = json_decode(DB::table('activity_log')->where('is_erasure_record', true)->sole()->properties, true);
    expect(array_column($proof['anonymised_rows'], 0))->toBe([DB::table('activity_log')->where('id', $free)->value('public_id')]);
});
