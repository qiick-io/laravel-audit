<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Qiick\Audit\Anonymisation\ActivityAnonymiser;
use Qiick\Audit\Audit;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Events\ActivityAnonymisedEvent;
use Qiick\Audit\Events\SubjectErasedEvent;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;

/*
 * The public pieces for products that erase in steps or scrub entries
 * themselves.
 */

uses(DatabaseMigrations::class);

const BATCH_USER_ID = '420000';
const BATCH_PUBLIC_ID = 'adadefad-cafe-401a-8cfa-00badca11ded';

beforeEach(function (): void {
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
    Relation::morphMap(['user' => AuthenticatableRecord::class]);
    $this->travelTo(now('UTC')->setDate(2026, 12, 23)->setTime(12, 0));
});

afterEach(function (): void {
    Relation::morphMap([], false);
});

/** @param array<string, mixed> $attributes */
function erasableRow(array $attributes = []): int
{
    return (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'log_name' => 'auth',
        'event' => 'updated',
        'description' => 'ada@example.test changed settings',
        'properties' => '{"ip":"192.0.2.7","reason":"kept"}',
        'schema_version' => 2,
        'causer_type' => 'user',
        'causer_id' => BATCH_USER_ID,
        'created_at' => now('UTC')->subDay(),
        ...$attributes,
    ]);
}

function batchSubject(string $tombstone = 'erased'): ErasureSubjectData
{
    return new ErasureSubjectData([new MorphReferenceData('user', BATCH_USER_ID)], $tombstone, ['ada@example.test', 'settings']);
}

/** @return list<int> */
function idsWithAdaEmail(): array
{
    return DB::table('activity_log')->whereLike('description', '%ada@example.test%')->orderBy('id')->pluck('id')
        ->map(fn (mixed $id): int => (int) $id)->all();
}

function publicIdOf(int $id): string
{
    return (string) DB::table('activity_log')->where('id', $id)->value('public_id');
}

it('erases in batches exactly what one erasure would, with a proof for each batch', function (): void {
    Event::fake([ActivityAnonymisedEvent::class, SubjectErasedEvent::class]);
    $mine = [
        erasableRow(),
        erasableRow(['causer_id' => null, 'causer_type' => null, 'owner_principal_public_id' => BATCH_PUBLIC_ID]),
    ];
    // A legacy candidate of somebody else: read, but not changed or counted.
    erasableRow(['causer_id' => '8', 'schema_version' => 1, 'description' => 'Somebody else']);
    $mine[] = erasableRow();
    $other = erasableRow(['causer_id' => '7']);
    $this->artisan('audit:seal')->assertSuccessful();
    $anonymiser = app(ActivityAnonymiser::class);

    $first = $anonymiser->anonymiseBatch(batchSubject(), [strtoupper(BATCH_PUBLIC_ID)], limit: 2);
    expect($first)->toMatchObject(['lastId' => $mine[1], 'anonymisedRows' => 2, 'heldUntil' => null, 'hasMoreRows' => true])
        ->and(idsWithAdaEmail())->toBe([$mine[2], $other])
        ->and(DB::table('activity_log')->where('id', $mine[0])->value('description'))->toBe('erased changed settings');
    $this->artisan('audit:verify')->assertSuccessful();

    $second = $anonymiser->anonymiseBatch(batchSubject(), [BATCH_PUBLIC_ID], $first->lastId);
    expect($second)->toMatchObject(['lastId' => $mine[2], 'anonymisedRows' => 1, 'heldUntil' => null, 'hasMoreRows' => false])
        ->and(idsWithAdaEmail())->toBe([$other])
        ->and(DB::table('activity_log')->where('is_erasure_record', true)->count())->toBe(2);
    $this->artisan('audit:verify')->assertSuccessful();

    // Nothing is left for a second pass or for the whole erasure.
    expect($anonymiser->anonymiseBatch(batchSubject(), [BATCH_PUBLIC_ID])->anonymisedRows)->toBe(0)
        ->and($anonymiser->anonymiseBatch(batchSubject(), [BATCH_PUBLIC_ID], 1_000_000))
        ->toMatchObject(['lastId' => 1_000_000, 'anonymisedRows' => 0, 'hasMoreRows' => false])
        ->and(app(AuditEraser::class)->erase(BATCH_USER_ID, BATCH_PUBLIC_ID, AuditEraser::ANONYMISE, identifiers: ['ada@example.test'])->changed())->toBe(0)
        ->and(DB::table('activity_log')->where('is_erasure_record', true)->count())->toBe(2);
    Event::assertNotDispatched(ActivityAnonymisedEvent::class);
});

it('scrubs public UUIDs from both explicit inputs on a linked entry in a batch', function (): void {
    $principalId = (string) Str::uuid();
    $id = erasableRow(['description' => "Linked account $principalId and principal ".BATCH_PUBLIC_ID]);
    $subject = new ErasureSubjectData(
        [new MorphReferenceData('user', BATCH_USER_ID)],
        'erased',
        publicIds: [$principalId],
    );

    $batch = app(ActivityAnonymiser::class)->anonymiseBatch($subject, [BATCH_PUBLIC_ID]);

    expect($batch->anonymisedRows)->toBe(1)
        ->and(DB::table('activity_log')->where('id', $id)->value('description'))
        ->toBe('Linked account erased and principal erased');
});

it('leaves held entries and says when the first hold ends', function (): void {
    erasableRow(['retain_until' => now('UTC')]);
    $held = [
        erasableRow(['retain_until' => now('UTC')->addMonths(2)]),
        erasableRow(['retain_until' => now('UTC')->addMonth()]),
    ];
    // Someone else's hold does not matter.
    erasableRow(['causer_id' => '7', 'description' => 'Other', 'retain_until' => now('UTC')->addDay()]);
    $before = DB::table('activity_log')->whereIn('id', $held)->orderBy('id')->get()->all();

    $batch = app(ActivityAnonymiser::class)->anonymiseBatch(batchSubject(), [BATCH_PUBLIC_ID]);

    expect($batch->anonymisedRows)->toBe(1)
        ->and($batch->heldUntil?->toIso8601String())->toBe(now('UTC')->addMonth()->toIso8601String())
        ->and(DB::table('activity_log')->whereIn('id', $held)->orderBy('id')->get()->all())->toEqual($before);

    $this->travelTo($batch->heldUntil);
    expect(app(ActivityAnonymiser::class)->anonymiseBatch(batchSubject(), [BATCH_PUBLIC_ID])->anonymisedRows)->toBe(1)
        ->and(idsWithAdaEmail())->toBe([$held[0]]);
});

it('reports a hold that starts while the batch runs', function (): void {
    $id = erasableRow();
    $hasHold = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use ($id, &$hasHold): void {
        // After the page read, not after the id and size queries before it.
        if (! $hasHold && str_contains($query->sql, 'description') && ! str_contains($query->sql, 'row_bytes')) {
            $hasHold = true;
            DB::table('activity_log')->where('id', $id)->update(['retain_until' => now('UTC')->addDay()]);
        }
    });

    $batch = app(ActivityAnonymiser::class)->anonymiseBatch(batchSubject(), [BATCH_PUBLIC_ID]);

    expect($hasHold)->toBeTrue()
        ->and($batch->anonymisedRows)->toBe(0)
        ->and($batch->heldUntil?->toIso8601String())->toBe(now('UTC')->addDay()->toIso8601String())
        ->and(idsWithAdaEmail())->toBe([$id]);
});

it('commits the entries and their proof together', function (): void {
    $id = erasableRow();
    DB::connection()->beforeExecuting(function (string $query): void {
        if (str_starts_with($query, 'insert into')) {
            throw new RuntimeException('The proof failed.');
        }
    });

    expect(fn () => app(ActivityAnonymiser::class)->anonymiseBatch(batchSubject(), [BATCH_PUBLIC_ID]))->toThrow(RuntimeException::class, 'The proof failed.')
        ->and(idsWithAdaEmail())->toBe([$id]);
});

it('refuses a batch it cannot run safely', function (array $publicIds, int $limit, string $tombstone, string $message): void {
    $id = erasableRow();

    expect(fn () => app(ActivityAnonymiser::class)->anonymiseBatch(batchSubject($tombstone), $publicIds, limit: $limit))->toThrow(InvalidArgumentException::class, $message)
        ->and(idsWithAdaEmail())->toBe([$id]);
})->with([
    'no public id' => [[], 500, 'erased', 'public UUIDs'],
    'an internal id' => [[BATCH_PUBLIC_ID, '42'], 500, 'erased', 'public UUIDs'],
    'no entries' => [[BATCH_PUBLIC_ID], 0, 'erased', 'An erasure batch reads 1 to 1000 entries.'],
    'too many entries' => [[BATCH_PUBLIC_ID], 1001, 'erased', 'An erasure batch reads 1 to 1000 entries.'],
    'a tombstone the patterns match' => [[BATCH_PUBLIC_ID], 500, 'x@example.com', 'must not look like'],
]);

it('accepts the smallest and the largest batch', function (int $limit): void {
    erasableRow();

    expect(app(ActivityAnonymiser::class)->anonymiseBatch(batchSubject(), [BATCH_PUBLIC_ID], limit: $limit)->anonymisedRows)->toBe(1);
})->with([1, 1000]);

it('reads 500 entries when no limit is given', function (): void {
    foreach (range(1, 501) as $entry) {
        erasableRow();
    }

    expect(app(ActivityAnonymiser::class)->anonymiseBatch(batchSubject(), [BATCH_PUBLIC_ID]))
        ->toMatchObject(['anonymisedRows' => 500, 'hasMoreRows' => true]);
});

it('tells whether an entry concerns a person', function (array $attributes, array $publicIds, bool $concerns): void {
    $row = DB::table('activity_log')->find(erasableRow($attributes));

    expect(ActivityAnonymiser::concernsPerson($row, batchSubject(), $publicIds))->toBe($concerns);
})->with([
    'causer' => [[], [BATCH_PUBLIC_ID], true],
    'causer, refs only' => [[], [], true],
    'subject, refs only' => [['causer_id' => '7', 'subject_type' => 'user', 'subject_id' => BATCH_USER_ID], [], true],
    'owner, any case' => [['causer_id' => '7', 'owner_principal_public_id' => BATCH_PUBLIC_ID], [strtoupper(BATCH_PUBLIC_ID)], true],
    'owner, refs only' => [['causer_id' => '7', 'owner_principal_public_id' => BATCH_PUBLIC_ID], [], false],
    'somebody else' => [['causer_id' => '7'], [BATCH_PUBLIC_ID], false],
    'somebody else, refs only' => [['causer_id' => '7'], [], false],
]);

it('records an erasure the product did itself', function (): void {
    $ids = [erasableRow(['causer_id' => '7']), erasableRow(['causer_id' => '7', 'retain_until' => now('UTC')])];
    $untouched = erasableRow(['causer_id' => '7']);
    $this->artisan('audit:seal')->assertSuccessful();
    $publicIds = array_map(publicIdOf(...), $ids);

    DB::transaction(function () use ($ids, $publicIds): void {
        DB::table('activity_log')->whereIn('id', $ids)->update(['description' => Audit::erasureTombstone()]);
        Audit::recordErasure([strtoupper($publicIds[0]), ...$publicIds]);
    });

    foreach (DB::table('activity_log')->whereIn('id', $ids)->get() as $row) {
        expect($row->anonymised_at)->not->toBeNull()->and($row->personal_salt)->toBeNull();
    }
    expect(DB::table('activity_log')->where('id', $untouched)->value('anonymised_at'))->toBeNull()
        ->and(DB::table('activity_log')->where('is_erasure_record', true)->count())->toBe(1);
    $this->artisan('audit:verify')->assertSuccessful();

    // The proof does not cover a later change.
    DB::table('activity_log')->where('id', $ids[0])->update(['description' => 'tampered']);
    $this->artisan('audit:verify')->assertFailed();
});

it('records an erasure of more entries than one proof holds', function (): void {
    $publicIds = array_map(fn (): string => (string) Str::uuid7(), range(1, 1001));
    foreach (array_chunk($publicIds, 200) as $chunk) {
        DB::table('activity_log')->insert(array_map(fn (string $publicId): array => ['public_id' => $publicId, 'description' => 'erased', 'created_at' => now('UTC')], $chunk));
    }

    DB::transaction(fn () => Audit::recordErasure($publicIds));

    expect(DB::table('activity_log')->where('is_erasure_record', true)->count())->toBe(2)
        ->and(DB::table('activity_log')->whereNotNull('anonymised_at')->count())->toBe(1001);
});

it('writes nothing when there is nothing to record', function (): void {
    DB::transaction(fn () => Audit::recordErasure([]));

    expect(DB::table('activity_log')->count())->toBe(0);
});

it('refuses to record an erasure outside the transaction of the change', function (): void {
    $id = erasableRow();

    expect(fn () => Audit::recordErasure([publicIdOf($id)]))->toThrow(LogicException::class, 'in the transaction')
        ->and(DB::table('activity_log')->where('id', $id)->value('anonymised_at'))->toBeNull();
});

it('refuses to prove a change to a protected or missing entry, and rolls it back', function (array $attributes, bool $isMissing): void {
    $id = erasableRow($attributes);
    $free = erasableRow();

    expect(fn () => DB::transaction(function () use ($id, $free, $isMissing): void {
        DB::table('activity_log')->whereIn('id', [$id, $free])->update(['description' => 'erased']);
        Audit::recordErasure([publicIdOf($free), $isMissing ? (string) Str::uuid7() : publicIdOf($id)]);
    }))->toThrow(LogicException::class, 'neither under a legal hold nor proofs')
        ->and(idsWithAdaEmail())->toBe([$id, $free])
        ->and(DB::table('activity_log')->count())->toBe(2);
})->with([
    'legal hold' => [fn (): array => ['retain_until' => now('UTC')->addSecond()], false],
    'proof' => [['is_erasure_record' => true], false],
    'missing' => [[], true],
]);

it('returns the configured tombstone and refuses an unusable one', function (): void {
    config()->set('audit.erasure_tombstone', '[gone]');
    expect(Audit::erasureTombstone())->toBe('[gone]');

    config()->set('audit.erasure_tombstone', ' ');
    expect(fn () => Audit::erasureTombstone())->toThrow(InvalidArgumentException::class, 'audit.erasure_tombstone');
});
