<?php

declare(strict_types=1);

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Qiick\Audit\Audit;

/*
 * The public helpers for a product's own purge steps. The session limits on
 * the server engines are in RetentionStatementLimitTest.
 */

uses(DatabaseMigrations::class);

beforeEach(function (): void {
    $this->travelTo(now('UTC')->setDate(2026, 12, 23)->setTime(12, 0));
});

/** @param array<string, mixed> $attributes */
function invitationRow(int $age, array $attributes = []): int
{
    return (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'log_name' => 'organisations',
        'event' => 'invited',
        'description' => 'Invitation',
        'properties' => '{"email":"ada@example.com","invitation_id":"kept"}',
        'created_at' => now('UTC')->subDays($age),
        ...$attributes,
    ]);
}

/** @return list<int> */
function idsWithEmail(): array
{
    return DB::table('activity_log')->whereLike('properties', '%ada@example.com%')->orderBy('id')->pluck('id')
        ->map(fn (mixed $id): int => (int) $id)->all();
}

it('clears the keys of the selected entries and keeps the chain verifiable', function (): void {
    $cleared = invitationRow(731);
    $otherEvent = invitationRow(731, ['event' => 'updated']);
    $otherBatch = invitationRow(731);
    $this->artisan('audit:seal')->assertSuccessful();

    expect(Audit::clearExpiredContext(DB::table('activity_log')->where('event', 'invited'), [$cleared, $otherEvent], ['email']))->toBe(1);

    $row = DB::table('activity_log')->find($cleared);
    expect(idsWithEmail())->toBe([$otherEvent, $otherBatch])
        ->and(json_decode((string) $row->properties, true))->toBe(['invitation_id' => 'kept'])
        ->and($row->anonymised_at)->not->toBeNull()
        ->and($row->personal_salt)->toBeNull()
        ->and(DB::table('activity_log')->where('is_erasure_record', true)->count())->toBe(1);
    $this->artisan('audit:verify')->assertSuccessful();
});

it('never changes held, proof or young entries, whatever the product selects', function (): void {
    $protected = [
        invitationRow(900, ['retain_until' => now('UTC')->addSecond()]),
        invitationRow(900, ['is_erasure_record' => true]),
        invitationRow(730),
    ];
    $cleared = [invitationRow(900, ['retain_until' => now('UTC')]), invitationRow(731)];
    $notInBatch = invitationRow(900);
    $everything = DB::table('activity_log')->where('event', 'none')->orWhere('event', 'invited');

    expect(Audit::clearExpiredContext($everything, [...$protected, ...$cleared], ['email']))->toBe(2)
        ->and(idsWithEmail())->toBe([...$protected, $notInBatch]);

    config()->set('audit.security_retention_days', 1000);
    expect(Audit::clearExpiredContext($everything, [$notInBatch], ['email']))->toBe(0);
});

it('refuses keys the package does not allow and changes nothing without keys or entries', function (): void {
    $id = invitationRow(900);
    $rows = DB::table('activity_log');

    expect(fn () => Audit::clearExpiredContext($rows, [$id], ['api_key_id']))->toThrow(InvalidArgumentException::class, 'The context keys must be a list')
        ->and(Audit::clearExpiredContext($rows, [$id], []))->toBe(0)
        ->and(Audit::clearExpiredContext($rows, [], ['email']))->toBe(0)
        ->and(idsWithEmail())->toBe([$id])
        ->and(DB::table('activity_log')->count())->toBe(1);
});

it('returns the result of limited work, however long it takes, and lets its failure through', function (): void {
    // An invalid policy must not stop the entry that records why the purge failed.
    config()->set('audit.retention.keep_latest', -1);
    $statements = 0;
    Event::listen(QueryExecuted::class, function () use (&$statements): void {
        $statements++;
    });

    expect(Audit::withStatementLimits(fn (): int => invitationRow(1)))->toBeInt()
        ->and($statements)->toBeGreaterThan(0)
        ->and(fn () => Audit::withStatementLimits(fn () => throw new LogicException('product failure')))->toThrow(LogicException::class, 'product failure');
});

it('refuses invalid limits before the work starts', function (string $setting): void {
    config()->set("audit.prune.{$setting}", 0);
    $hasStarted = false;

    expect(function () use (&$hasStarted): void {
        Audit::withStatementLimits(function () use (&$hasStarted): void {
            $hasStarted = true;
        });
    })->toThrow(InvalidArgumentException::class, "audit.prune.{$setting}")
        ->and($hasStarted)->toBeFalse();
})->with(['lock_timeout_seconds', 'statement_timeout_seconds']);
