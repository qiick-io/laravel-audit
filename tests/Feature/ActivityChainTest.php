<?php

declare(strict_types=1);

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Qiick\Audit\Audit;
use Qiick\Audit\AuditContext;
use Qiick\Audit\Console\Commands\VerifyActivityChainCommand;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Contracts\OrganisationResolverContract;
use Qiick\Audit\Data\AnonymisationReportData;
use Qiick\Audit\Data\AuditActorData;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Data\RetentionPurgeResultData;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Erasure\ErasureReport;
use Qiick\Audit\Export\AuditExporter;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\ActivityChainService;
use Qiick\Audit\Services\RetentionPurgeService;
use Qiick\Audit\Services\SecretAttributeFloorService;
use Qiick\Audit\Testing\FakeOrganisationResolver;
use Qiick\Audit\Tests\Support\CreatesKeyedRecordTables;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;
use Qiick\Audit\Tests\Support\Models\UuidKeyedRecord;
use Qiick\Audit\Tests\Support\PurgeClock;

/*
 * The hash chain (issue #34, decision 2026-12-01-schema-headroom): audit:seal
 * links rows per organisation, audit:verify walks every chain end to end and
 * reports the first break; erasure, legal holds and the retention prune keep
 * every chain verifiable.
 */

uses(DatabaseMigrations::class);

const ORGANISATION_A = '0193a3b0-7c1d-7000-8000-0000000000aa';
const ORGANISATION_B = '0193a3b0-7c1d-7000-8000-0000000000bb';
/** Chain start and initialisation records live above every seal position. */
const CHAIN_RECORD_FLOOR = 4611686018427387904;
const CHAIN_EVIDENCE_PAYLOAD_FIELDS = ['activity_table', 'chain_partition', 'first_position', 'last_position', 'previous_hash', 'content_hash', 'created_at', 'kind', 'holds_digest'];

beforeEach(function (): void {
    $this->travelTo(now('UTC')->setDate(2026, 12, 1)->setTime(12, 0));
    config()->set('audit.retention.keep_latest', 0);
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
    CreatesKeyedRecordTables::create();
});

function chainRow(?string $organisationId, string $description = 'ada@example.test signed in', int $minutesAgo = 10, array $attributes = []): int
{
    return (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'log_name' => 'auth',
        'event' => 'signed-in',
        'description' => $description,
        'organisation_id' => $organisationId,
        'chain_key' => $organisationId,
        'properties' => json_encode(['email' => 'ada@example.com'], JSON_THROW_ON_ERROR),
        'created_at' => now('UTC')->subMinutes($minutesAgo),
        ...$attributes,
    ]);
}

/** @return array{exit: int, output: string} */
function verifyChains(): array
{
    $exitCode = Artisan::call('audit:verify');

    return ['exit' => $exitCode, 'output' => Artisan::output()];
}

/** A stored reviewer for historical gap acknowledgements. */
function gapReviewer(): AuthenticatableRecord
{
    return AuthenticatableRecord::query()->create(['name' => 'Reviewer']);
}

/** Acknowledges every evidence initialisation awaiting review, as an operator does after a reviewed upgrade. */
function acknowledgeInitialisations(): void
{
    foreach (DB::table('audit_chain_evidence')->where('kind', 'chain-initialisation')->get() as $record) {
        Audit::acknowledgeChainInitialisation($record->chain_partition === '' ? null : $record->chain_partition,
            (int) $record->first_position - CHAIN_RECORD_FLOOR, 'Compared with the archived export', gapReviewer());
    }
}

function sealChains(): int
{
    // Chain tests assert refused chains themselves.
    return sealAsScheduled(shouldRequireEveryChain: false);
}

it('stamps the organisation as chain key on every logged row', function (): void {
    activity()->tap(Audit::inOrganisation(ORGANISATION_A))->log('tenant row');
    activity()->log('instance row');

    expect(DB::table('activity_log')->orderBy('id')->pluck('chain_key')->all())->toBe([ORGANISATION_A, null]);
});

it('links each organisation and the instance into separate chains, in id order', function (): void {
    $firstOfA = chainRow(ORGANISATION_A);
    $instance = chainRow(null);
    $secondOfA = chainRow(ORGANISATION_A);
    $firstOfB = chainRow(ORGANISATION_B);

    $logger = Log::spy();
    $this->artisan('audit:seal')->expectsOutput('Sealed 4 rows.')->assertSuccessful();
    $logger->shouldNotHaveReceived('warning');

    $rows = DB::table('activity_log')->get()->keyBy('id');

    expect($rows[$firstOfA]->previous_hash)->toBeNull()
        ->and($rows[$secondOfA]->previous_hash)->toBe($rows[$firstOfA]->content_hash)
        ->and($rows[$instance]->previous_hash)->toBeNull()
        ->and($rows[$firstOfB]->previous_hash)->toBeNull()
        ->and($rows[$firstOfA]->content_hash)->toStartWith('hmac-sha256:v1:')
        ->and($rows[$firstOfA]->personal_digest)->toStartWith('hmac-sha256:v1:')
        ->and(strlen((string) $rows[$firstOfA]->personal_salt))->toBe(32)
        ->and(verifyChains())->toMatchArray(['exit' => 0]);

    $thirdOfA = chainRow(ORGANISATION_A);
    sealChains();

    expect(DB::table('activity_log')->where('id', $thirdOfA)->value('previous_hash'))->toBe($rows[$secondOfA]->content_hash)
        ->and(verifyChains()['output'])->toContain('Verified 5 rows; 0 gaps');
});

it('leaves rows younger than the seal delay, and every row after them, for the next run', function (): void {
    $old = chainRow(ORGANISATION_A, minutesAgo: 10);
    $young = chainRow(ORGANISATION_A, minutesAgo: 4);
    $oldAfterYoung = chainRow(ORGANISATION_A, minutesAgo: 6);

    expect(sealChains())->toBe(1)
        ->and(DB::table('activity_log')->whereNotNull('content_hash')->pluck('id')->map(fn (mixed $id): int => (int) $id)->all())->toBe([$old]);

    $this->travel(1)->minutes();

    expect(sealChains())->toBe(2)
        ->and(DB::table('activity_log')->where('id', $oldAfterYoung)->value('previous_hash'))
        ->toBe(DB::table('activity_log')->where('id', $young)->value('content_hash'));
});

it('keeps the personal salt out of sealed activity serialisation and export', function (bool $isKeyed): void {
    config()->set('audit.chain.keyed', $isKeyed);
    $person = AuthenticatableRecord::query()->create(['name' => 'Export subject']);
    $activity = activity()->causedBy($person)->log('Account updated');
    $this->travel(10)->minutes();
    $this->artisan('audit:seal')->expectsOutput('Sealed 1 rows.')->assertSuccessful();

    $sealed = Activity::query()->sole();
    expect($sealed->personal_salt)->toBeString()
        ->and(array_key_exists('personal_salt', $sealed->toArray()))->toBeFalse()
        ->and($sealed->toJson())->not->toContain('"personal_salt":')
        ->and(array_key_exists('personal_salt', $sealed->makeVisible('personal_salt')->toArray()))->toBeFalse()
        ->and(array_key_exists('personal_salt', $sealed->setVisible(['public_id', 'personal_salt'])->toArray()))->toBeFalse();

    Route::get('/sealed-activity', static fn () => Activity::query()->sole());

    $this->getJson('/sealed-activity')->assertOk()->assertJsonMissingPath('personal_salt');
    app()->forgetScopedInstances();
    $this->getJson('/sealed-activity')->assertOk()->assertJsonMissingPath('personal_salt');

    $rows = iterator_to_array(app(AuditExporter::class)->export((string) $person->getKey(), (string) Str::uuid7())['activity_log']['rows'], false);

    expect($rows)->toHaveCount(1)
        ->and($rows[0]['public_id'])->toBe($activity?->public_id)
        ->and($rows[0])->not->toHaveKey('personal_salt');
})->with(['keyed' => true, 'unkeyed' => false]);

it('drops the salt from native serialization without changing the model', function (): void {
    $id = chainRow(ORGANISATION_A);
    expect(sealChains())->toBe(1);
    $sealed = Activity::query()->findOrFail($id);
    $salt = $sealed->personal_salt;
    assert(is_string($salt));
    $sealed->personal_salt = str_repeat('f', 32);
    $sealed->syncChanges();

    $serialized = serialize($sealed);
    $restored = unserialize($serialized, ['allowed_classes' => [Activity::class]]);

    expect(str_contains($serialized, $salt))->toBeFalse()
        ->and(str_contains($serialized, str_repeat('f', 32)))->toBeFalse()
        ->and(str_contains($serialized, 'personal_salt'))->toBeFalse()
        ->and($restored)->toBeInstanceOf(Activity::class)
        ->and($restored->is($sealed))->toBeTrue()
        ->and($restored->getRawOriginal('description'))->toBe($sealed->getRawOriginal('description'))
        ->and($restored->getRawOriginal('personal_salt'))->toBeNull()
        ->and($restored->getAttributes())->not->toHaveKey('personal_salt')
        ->and($sealed->getRawOriginal('personal_salt'))->toBe($salt)
        ->and($sealed->personal_salt)->toBe(str_repeat('f', 32));
});

it('replicates sealed activity without its seal state or generated partition', function (bool $isQuiet): void {
    $id = chainRow(ORGANISATION_A);
    expect(sealChains())->toBe(1);
    $sealed = Activity::query()->findOrFail($id);
    $replica = $isQuiet ? $sealed->replicateQuietly(['event']) : $sealed->replicate(['event']);
    $excluded = array_diff([...Activity::reservedColumns(), 'chain_partition', 'is_erasure_record', 'event'], ['chain_key']);

    expect(array_intersect($excluded, array_keys($replica->getAttributes())))->toBe([])
        ->and($replica->organisation_id)->toBe(ORGANISATION_A)
        ->and($replica->save())->toBeTrue()
        ->and($replica->public_id)->not->toBe($sealed->public_id)
        ->and($replica->refresh()->personal_salt)->toBeNull()
        ->and($replica->chain_key)->toBe(ORGANISATION_A);
})->with(['replicate' => false, 'replicate quietly' => true]);

it('seals each row once when two database sessions contend for the same chain', function (): void {
    $driver = DB::getDriverName();

    if ($driver === 'sqlite') {
        $this->markTestSkipped('Needs two sessions with row locks on a server engine.');
    }

    chainRow(ORGANISATION_A);
    chainRow(ORGANISATION_A);
    $firstConnection = DB::getDefaultConnection();
    $secondConnection = 'second_seal_session';
    config()->set("database.connections.{$secondConnection}", config("database.connections.{$firstConnection}"));
    DB::connection($secondConnection)->statement($driver === 'pgsql'
        ? "SET lock_timeout = '1s'"
        : 'SET SESSION innodb_lock_wait_timeout = 1');
    $sealFromSecondSession = static function () use ($firstConnection, $secondConnection): int {
        DB::setDefaultConnection($secondConnection);

        try {
            return sealChains();
        } finally {
            DB::setDefaultConnection($firstConnection);
        }
    };

    $secondSessionWaited = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use ($driver, $firstConnection, $sealFromSecondSession, &$secondSessionWaited): void {
        if ($secondSessionWaited || $query->connectionName !== $firstConnection
            || ! str_contains($query->sql, ' in (') || ! str_ends_with($query->sql, 'for update')) {
            return;
        }

        try {
            $sealFromSecondSession();
        } catch (QueryException $exception) {
            $secondSessionWaited = $driver === 'pgsql'
                ? $exception->getCode() === '55P03'
                : ($exception->errorInfo[1] ?? null) === 1205;

            if (! $secondSessionWaited) {
                throw $exception;
            }
        }
    });

    try {
        expect(sealChains())->toBe(2)
            ->and($secondSessionWaited)->toBeTrue()
            ->and($sealFromSecondSession())->toBe(0)
            ->and(Activity::query()->orderBy('id')->get()->map(static fn (Activity $row): int => (int) $row->chain_position)->all())->toBe([1, 2])
            ->and(verifyChains()['exit'])->toBe(0);
    } finally {
        DB::purge($secondConnection);
    }
});

it('reports the first break of a chain when a sealed row is changed', function (string $column, mixed $value, string $reason): void {
    chainRow(ORGANISATION_A);
    $tampered = chainRow(ORGANISATION_A);
    chainRow(ORGANISATION_A);
    chainRow(ORGANISATION_B);
    sealChains();
    $publicId = DB::table('activity_log')->where('id', $tampered)->value('public_id');

    DB::table('activity_log')->where('id', $tampered)->update([$column => $value]);
    $result = verifyChains();

    expect($result['exit'])->toBe(1)
        ->and($result['output'])->toContain('chain '.ORGANISATION_A.": row {$publicId}: {$reason}")
        ->and($result['output'])->not->toContain('chain '.ORGANISATION_B.':');
})->with([
    'the event' => ['event', 'signed-out', 'content_hash does not match the row'],
    'the time' => ['created_at', '2026-12-01 11:00:00', 'content_hash does not match the row'],
    'the organisation' => ['organisation_id', ORGANISATION_B, 'content_hash does not match the row'],
    'the description' => ['description', 'Grace Hopper signed in', 'personal data changed after the row was sealed'],
    'the properties' => ['properties', '{"email":"grace@example.com"}', 'personal data changed after the row was sealed'],
    'the stored hash' => ['content_hash', 'sha256:v1:'.str_repeat('0', 64), 'content_hash does not match the row'],
    'an unknown hash format' => ['content_hash', 'sha512:v1:'.str_repeat('0', 128), 'content_hash does not match the row'],
    'the salt, without an erasure' => ['personal_salt', null, 'personal_salt was removed without a recorded erasure'],
]);

it('reports a deleted or unlinked row that the prune could not have deleted', function (string $tampering): void {
    $first = chainRow(ORGANISATION_A);
    $middle = chainRow(ORGANISATION_A);
    $last = chainRow(ORGANISATION_A);
    sealChains();
    $firstPublicId = DB::table('activity_log')->where('id', $first)->value('public_id');
    $middlePublicId = DB::table('activity_log')->where('id', $middle)->value('public_id');
    $lastPublicId = DB::table('activity_log')->where('id', $last)->value('public_id');

    match ($tampering) {
        'deleted' => DB::table('activity_log')->where('id', $middle)->delete(),
        'hash removed' => DB::table('activity_log')->where('id', $middle)->update(['content_hash' => null]),
    };

    $expectedBreak = $tampering === 'deleted'
        ? "row {$lastPublicId}: previous_hash does not link to row {$firstPublicId}"
        : 'row '.$middlePublicId.': content_hash does not match the row';

    expect(verifyChains()['output'])->toContain($expectedBreak);
})->with(['deleted', 'hash removed']);

it('accepts the gaps the retention prune leaves, at the start and inside a chain', function (): void {
    $prunedFirst = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 400, attributes: ['log_name' => 'general']);
    $heldOld = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 399, attributes: ['log_name' => 'general', 'retain_until' => '2027-01-01 00:00:00']);
    $prunedMiddle = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 398, attributes: ['log_name' => 'general']);
    chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 10);
    sealChains();

    $purge = RetentionPurgeService::fromConfig(config())->purge(365);

    expect($purge->generalRows)->toBe(2)
        ->and(DB::table('activity_log')->whereIn('id', [$prunedFirst, $prunedMiddle])->exists())->toBeFalse();

    $result = verifyChains();

    expect($result['exit'])->toBe(0)
        ->and($result['output'])->toContain('Verified 2 rows; 2 gaps')
        ->and(DB::table('activity_log')->where('id', $heldOld)->exists())->toBeTrue()
        // A re-run of the evidence migration accepts the prune receipts.
        ->and(fn () => ActivityChainService::initialiseEvidence())->not->toThrow(RuntimeException::class);
});

it('reports a hash removed inside an old stretch the prune could have deleted', function (): void {
    chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 400);
    $unlinked = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 399);
    chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 398);
    sealChains();
    $publicId = DB::table('activity_log')->where('id', $unlinked)->value('public_id');
    DB::table('activity_log')->where('id', $unlinked)->update(['content_hash' => null]);

    expect(verifyChains())->toMatchArray(['exit' => 1])
        ->and(verifyChains()['output'])->toContain("row {$publicId}: content_hash does not match the row");
});

it('requires every sealed row still covered by retention policy', function (int $age, string $logName, array $attributes, int $keepLatest): void {
    config()->set('audit.retention.keep_latest', $keepLatest);
    $minutesPerDay = 60 * 24;
    chainRow(ORGANISATION_A, minutesAgo: ($age + 1) * $minutesPerDay, attributes: ['log_name' => $logName]);
    $required = chainRow(ORGANISATION_A, minutesAgo: $age * $minutesPerDay, attributes: ['log_name' => $logName, ...$attributes]);
    chainRow(ORGANISATION_A, minutesAgo: ($age - 1) * $minutesPerDay, attributes: ['log_name' => $logName]);
    sealChains();
    RetentionPurgeService::fromConfig(config())->purge(365);

    expect(verifyChains()['exit'])->toBe(0)
        ->and(DB::table('activity_log')->where('id', $required)->delete())->toBe(1)
        ->and(verifyChains()['exit'])->toBe(1);
})->with([
    'legal hold beyond both floors' => [800, 'auth', ['retain_until' => '2030-01-01 00:00:00'], 0],
    'security floor' => [399, 'auth', [], 0],
    'keep_latest beyond both floors' => [800, 'default', [], 2],
]);

it('requires the sealed end of the chain even when no activity survives', function (bool $shouldKeepPrefix): void {
    chainRow(ORGANISATION_A, minutesAgo: 20);
    $tail = chainRow(ORGANISATION_A);
    sealChains();

    $rows = DB::table('activity_log');

    if ($shouldKeepPrefix) {
        $rows->where('id', $tail);
    }

    $rows->delete();

    expect(verifyChains()['exit'])->toBe(1);
})->with(['missing tail' => true, 'missing chain' => false]);

it('fails verification and sealing when a sealed partition lacks its checkpoint', function (): void {
    chainRow(ORGANISATION_A, minutesAgo: 20);
    $tail = chainRow(ORGANISATION_A);
    sealChains();
    DB::table('audit_chain_evidence')->where('first_position', 0)->delete();
    DB::table('activity_log')->where('id', $tail)->delete();
    $candidate = chainRow(ORGANISATION_A);
    $evidence = DB::table('audit_chain_evidence')->get()->all();

    expect(verifyChains()['exit'])->toBe(1)
        ->and(app(ActivityChainService::class)->seal())->toBe(['sealed' => 0, 'failed_chains' => [ORGANISATION_A]])
        ->and(DB::table('activity_log')->where('id', $candidate)->value('content_hash'))->toBeNull()
        ->and(DB::table('audit_chain_evidence')->get()->all())->toEqual($evidence);
});

it('requires authenticated hold state before pruning a sealed row', function (): void {
    $held = chainRow(null, minutesAgo: 60 * 24 * 800, attributes: ['retain_until' => '2030-01-01 00:00:00']);
    sealChains();
    DB::table('activity_log')->where('id', $held)->update(['retain_until' => null]);

    expect(RetentionPurgeService::fromConfig(config())->purge(0)->failedChains)->toBe(['instance'])
        ->and(DB::table('activity_log')->where('id', $held)->exists())->toBeTrue()
        ->and(verifyChains()['exit'])->toBe(1);
});

it('cannot prune a sealed row after its checkpoint was removed', function (): void {
    $expired = chainRow(null, minutesAgo: 60 * 24 * 800);
    sealChains();
    DB::table('audit_chain_evidence')->delete();

    expect(RetentionPurgeService::fromConfig(config())->purge(0)->failedChains)->toBe(['instance'])
        ->and(DB::table('activity_log')->where('id', $expired)->exists())->toBeTrue();
});

it('keeps processing the next partition when a prune candidate has invalid evidence', function (string $invalidState): void {
    $expired = 60 * 24 * 800;
    $damaged = chainRow(ORGANISATION_A, minutesAgo: $expired);
    $healthy = chainRow(ORGANISATION_B, minutesAgo: $expired);
    sealChains();
    $rows = DB::table('activity_log');
    $evidence = DB::table('audit_chain_evidence');

    match ($invalidState) {
        'checkpoint' => (clone $evidence)->where('chain_partition', ORGANISATION_A)->delete(),
        'incomplete seal' => (clone $rows)->where('id', $damaged)->update(['content_hash' => null, 'retention_digest' => null]),
        'unsigned row' => (clone $rows)->where('id', $damaged)->update(['chain_position' => null, 'content_hash' => null]),
    };

    $failed = [];
    $pruned = ActivityChainService::prune((clone $rows)->whereIn('id', [$damaged, $healthy]), RetentionPurgeService::fromConfig(config()), $failed);

    expect($pruned)->toBe(1)
        ->and($failed)->toBe([ORGANISATION_A => true])
        ->and($rows->pluck('id')->map(fn (mixed $id): int => (int) $id)->all())->toBe([$damaged]);
})->with(['checkpoint', 'incomplete seal', 'unsigned row']);

it('reports a missing seal checkpoint even when the partition has no new rows', function (): void {
    chainRow(ORGANISATION_A);
    sealChains();
    DB::table('audit_chain_evidence')->where('chain_partition', ORGANISATION_A)->delete();

    expect(app(ActivityChainService::class)->seal())->toBe(['sealed' => 0, 'failed_chains' => [ORGANISATION_A]]);
});

it('requires authenticated newer rows before pruning a sealed entry under keep_latest', function (bool $isWitnessSealed): void {
    config()->set('audit.retention.keep_latest', 1);
    $kept = chainRow(null, minutesAgo: 60 * 24 * 800);
    $newer = chainRow(null, minutesAgo: 60 * 24 * 801);
    // The older entry was written after the newer one, so the first seal is late and needs its review.
    sealChains();
    acknowledgeInitialisations();

    if ($isWitnessSealed) {
        DB::table('activity_log')->where('id', $newer)->update(['created_at' => now('UTC')]);
    } else {
        chainRow(null, minutesAgo: 1);
    }

    $result = RetentionPurgeService::fromConfig(config())->purge(0);

    expect($result->securityRows)->toBe($isWitnessSealed ? 0 : 1)
        ->and(DB::table('activity_log')->where('id', $kept)->exists())->toBeTrue();
})->with(['modified witness' => true, 'unsealed witness' => false]);

it('preserves chain continuity across pruning and sealing when every old row expires', function (): void {
    $first = chainRow(null, minutesAgo: 60 * 24 * 800);
    $second = chainRow(null, minutesAgo: 60 * 24 * 799);
    expect(sealChains())->toBe(2);
    $lastHash = DB::table('activity_log')->where('id', $second)->value('content_hash');

    expect(RetentionPurgeService::fromConfig(config())->purge(0)->securityRows)->toBe(2)
        ->and(DB::table('activity_log')->whereIn('id', [$first, $second])->exists())->toBeFalse()
        ->and(verifyChains()['output'])->toContain('Verified 0 rows; 1 gaps');

    $receipt = DB::table('audit_chain_evidence')->where('first_position', '>', 0)->where('first_position', '<', CHAIN_RECORD_FLOOR)->sole();
    expect((int) $receipt->first_position)->toBe(1)
        ->and((int) $receipt->last_position)->toBe(2)
        ->and($receipt->content_hash)->toBe($lastHash);

    $next = chainRow(null);
    expect(sealChains())->toBe(1)
        ->and((int) DB::table('activity_log')->where('id', $next)->value('chain_position'))->toBe(3)
        ->and(DB::table('activity_log')->where('id', $next)->value('previous_hash'))->toBe($lastHash)
        ->and(verifyChains()['output'])->toContain('Verified 1 rows; 1 gaps');
});

it('requires valid continuity evidence even when the remaining rows are intact', function (int $position, string $change): void {
    chainRow(null, minutesAgo: 60 * 24 * 800);
    chainRow(null);
    sealChains();
    RetentionPurgeService::fromConfig(config())->purge(0);

    DB::table('audit_chain_evidence')->where('first_position', $position)->update(['digest' => $change]);

    expect(verifyChains()['exit'])->toBe(1);
})->with(['prune receipt' => [1, 'invalid'], 'seal checkpoint' => [0, 'invalid']]);

it('reports a row retention failure before checking the chain checkpoint', function (): void {
    $id = chainRow(null);
    sealChains();
    DB::table('activity_log')->where('id', $id)->update(['retention_digest' => null]);

    expect(verifyChains()['output'])->toContain('retention policy inputs do not match the signed row');
});

it('reports a malformed stored hold date as an unauthenticated retention state', function (): void {
    $id = chainRow(null);
    sealChains();
    $write = fn () => DB::table('activity_log')->where('id', $id)->update(['retain_until' => 'invalid date']);

    if (DB::getDriverName() !== 'sqlite') {
        expect($write)->toThrow(QueryException::class);

        return;
    }

    $write();
    expect(verifyChains()['output'])->toContain('retention policy inputs do not match the signed row');
});

it('retains a prune candidate when a stored seal timestamp cannot be read', function (string $table, string $column): void {
    $id = chainRow(null, minutesAgo: 60 * 24 * 800);
    sealChains();
    $write = fn () => DB::table($table)->update([$column => 'invalid date']);

    if (DB::getDriverName() !== 'sqlite') {
        expect($write)->toThrow(QueryException::class);

        return;
    }

    $write();
    expect(Audit::prune()->failedChains)->toBe(['instance'])
        ->and(DB::table('activity_log')->where('id', $id)->exists())->toBeTrue();
})->with([
    'seal predecessor' => ['activity_log', 'previous_created_at'],
    'checkpoint' => ['audit_chain_evidence', 'created_at'],
]);

it('verifies an intact head without scanning retention receipts', function (): void {
    chainRow(null);
    sealChains();
    $receiptQueries = 0;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$receiptQueries): void {
        if (str_contains($query->sql, 'audit_chain_evidence') && str_contains($query->sql, ' between ')) {
            $receiptQueries++;
        }
    });

    expect(verifyChains()['exit'])->toBe(0)->and($receiptQueries)->toBe(0);
});

it('refuses to reseal a retention state it cannot authenticate', function (): void {
    $id = chainRow(null, attributes: ['retention_digest' => 'invalid']);

    expect(fn () => sealChains())->toThrow(RuntimeException::class, 'failed retention verification')
        ->and(DB::table('activity_log')->where('id', $id)->value('chain_position'))->toBeNull()
        ->and(DB::table('audit_chain_evidence')->count())->toBe(0);
});

it('prunes an expired instance row while retaining its chain head', function (): void {
    $old = chainRow(null, minutesAgo: 60 * 24 * 800);
    $head = chainRow(null);
    sealChains();

    expect(Audit::prune()->securityRows)->toBe(1)
        ->and(DB::table('activity_log')->where('id', $old)->exists())->toBeFalse()
        ->and(DB::table('activity_log')->where('id', $head)->exists())->toBeTrue()
        ->and(verifyChains()['exit'])->toBe(0);
});

it('bounds retries for receipt writes and does not commit a partial deletion', function (int $conflicts): void {
    $id = chainRow(null, minutesAgo: 60 * 24 * 800);
    sealChains();
    $attempts = 0;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use ($conflicts, &$attempts): void {
        if ($attempts < $conflicts && str_starts_with($query->sql, 'insert into') && str_contains($query->sql, 'audit_chain_evidence')) {
            $attempts++;

            throw new RuntimeException('database is locked');
        }
    });

    if ($conflicts === 2) {
        expect(Audit::prune()->securityRows)->toBe(1);
    } else {
        expect(fn () => Audit::prune())->toThrow(RuntimeException::class, 'database is locked');
    }

    expect($attempts)->toBe($conflicts)
        ->and(DB::table('activity_log')->where('id', $id)->exists())->toBe($conflicts === 3)
        ->and(verifyChains()['exit'])->toBe(0);
})->with([2, 3]);

it('rolls back a retention deletion when its receipt cannot commit', function (): void {
    $expired = chainRow(null, minutesAgo: 60 * 24 * 800);
    sealChains();
    $hasFailed = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasFailed): void {
        if (! $hasFailed && str_starts_with($query->sql, 'insert into') && str_contains($query->sql, 'audit_chain_evidence')) {
            $hasFailed = true;

            throw new RuntimeException('Simulated retention receipt failure.');
        }
    });
    $purger = RetentionPurgeService::fromConfig(config());

    expect(fn () => $purger->purge(0))->toThrow(RuntimeException::class, 'Simulated retention receipt failure.')
        ->and(DB::table('activity_log')->where('id', $expired)->exists())->toBeTrue()
        ->and(DB::table('audit_chain_evidence')->count())->toBe(2)
        ->and($purger->purge(0)->securityRows)->toBe(1)
        ->and(verifyChains()['exit'])->toBe(0);
});

it('applies the purge deadline to receipts and rolls back an unfinished batch', function (): void {
    config()->set('audit.prune.chunk_size', 1);
    config()->set('audit.prune.max_seconds_per_run', 1);
    $first = chainRow(null, minutesAgo: 60 * 24 * 800);
    $second = chainRow(null, minutesAgo: 60 * 24 * 799);
    sealChains();
    $deletions = 0;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$deletions): void {
        if (str_starts_with($query->sql, 'delete from') && str_contains($query->sql, 'activity_log') && ++$deletions === 2) {
            PurgeClock::advance(seconds: 1);
        }
    });

    $result = RetentionPurgeService::fromConfig(config())->purge(0);

    expect($result->securityRows)->toBe(1)
        ->and($result->hasRemainingWork)->toBeTrue()
        ->and(DB::table('activity_log')->where('id', $first)->exists())->toBeFalse()
        ->and(DB::table('activity_log')->where('id', $second)->exists())->toBeTrue()
        ->and(verifyChains()['exit'])->toBe(0);
});

it('initialises a checkpoint and retention state for pre-upgrade sealed rows in the migration', function (): void {
    $old = chainRow(null, minutesAgo: 60 * 24 * 800);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    $lockedFirstRow = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$lockedFirstRow): void {
        if (preg_match('/^select ["`]id["`] from ["`]activity_log["`] order by ["`]id["`] asc limit 1\b/', $query->sql) === 1) {
            $lockedFirstRow = true;
        }
    });
    $migration->up();
    acknowledgeInitialisations();

    expect($lockedFirstRow)->toBeTrue()
        ->and(DB::table('audit_chain_evidence')->where('first_position', 0)->exists())->toBeTrue()
        ->and(verifyChains()['exit'])->toBe(0)
        ->and(RetentionPurgeService::fromConfig(config())->purge(0)->securityRows)->toBe(1)
        ->and(DB::table('activity_log')->where('id', $old)->exists())->toBeFalse();
});

it('records damaged pre-upgrade rows as historical breaks and checkpoints healthy partitions', function (): void {
    $damaged = chainRow(ORGANISATION_A, minutesAgo: 20);
    $healthy = chainRow(ORGANISATION_B);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $damaged)->update(['event' => 'changed']);
    $migration->up();
    acknowledgeInitialisations();
    $evidence = DB::table('audit_chain_evidence')->where('chain_partition', ORGANISATION_A);
    $checkpoint = (clone $evidence)->where('first_position', 0)->sole();
    $break = (clone $evidence)->where('kind', 'historical-break')->sole();

    expect(DB::table('activity_log')->where('id', $damaged)->value('retention_digest'))->toBeNull()
        ->and(DB::table('activity_log')->where('id', $healthy)->value('retention_digest'))->toBeString()
        ->and($checkpoint->content_hash)->toBe('')
        ->and($checkpoint->created_at)->toBe(now('UTC')->format('Y-m-d H:i:s'))
        ->and($break->content_hash)->toBe('')
        ->and(ActivityChainService::blockedPartitions(DB::connection(), 'activity_log'))->toBe([ORGANISATION_A => true])
        ->and(fn () => Audit::acknowledgeHistoricalGap(ORGANISATION_A, 1, 'Reviewed', gapReviewer()))->toThrow(RuntimeException::class)
        ->and(verifyChains()['output'])->toContain('seal position 1: historical break recorded during migration');

    DB::table('activity_log')->where('id', $damaged)->delete();
    expect(verifyChains()['output'])->toContain('seal position 1: historical break recorded during migration');
});

it('reports a failed partition and prunes healthy partitions in the same run', function (bool $isHistorical): void {
    $neighbour = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 810, attributes: ['retain_until' => now('UTC')->subDay()]);
    $damaged = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 805);
    $healthy = chainRow(ORGANISATION_B, minutesAgo: 60 * 24 * 800);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';

    if ($isHistorical) {
        $migration->down();
    }

    DB::table('activity_log')->where('id', $damaged)->update(['event' => 'changed']);

    if ($isHistorical) {
        $migration->up();
        acknowledgeInitialisations();
    }

    $evidence = DB::table('audit_chain_evidence')->where('chain_partition', ORGANISATION_A);
    $before = (clone $evidence)->orderBy('first_position')->get()->all();
    $writesToFailedChain = 0;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$writesToFailedChain): void {
        if (str_starts_with($query->sql, 'insert into') && str_contains($query->sql, 'audit_chain_evidence')
            && in_array(ORGANISATION_A, $query->bindings, true)) {
            $writesToFailedChain++;
        }
    });

    $this->artisan('audit:prune')
        ->expectsOutput('Purged 0 general rows and 1 security rows.')
        ->expectsOutputToContain(ORGANISATION_A)
        ->assertFailed();

    expect(DB::table('activity_log')->whereIn('id', [$damaged, $neighbour])->count())->toBe(2)
        ->and(DB::table('activity_log')->where('id', $healthy)->exists())->toBeFalse()
        ->and(DB::table('audit_chain_evidence')->where('chain_partition', ORGANISATION_B)->where('first_position', 1)->exists())->toBeTrue()
        ->and($writesToFailedChain)->toBe(0)
        ->and($evidence->orderBy('first_position')->get()->all())->toEqual($before);
})->with(['recorded at migration' => true, 'found during purge' => false]);

it('reports a skipped partition through the activitylog clean command', function (): void {
    $damaged = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 810);
    $healthy = chainRow(ORGANISATION_B, minutesAgo: 60 * 24 * 800);
    sealChains();
    DB::table('activity_log')->where('id', $damaged)->update(['event' => 'changed']);

    $this->artisan('activitylog:clean', ['log' => 'auth'])
        ->expectsOutput('Deleted 1 record(s) from the activity log.')
        ->expectsOutputToContain(ORGANISATION_A)
        ->assertFailed();

    expect(DB::table('activity_log')->where('id', $damaged)->exists())->toBeTrue()
        ->and(DB::table('activity_log')->where('id', $healthy)->exists())->toBeFalse();
});

it('uses healthy retention witnesses when a different partition is blocked', function (): void {
    config()->set('audit.retention.keep_latest', 1);
    $expired = chainRow(ORGANISATION_B, minutesAgo: 60 * 24 * 810);
    $kept = chainRow(ORGANISATION_B, minutesAgo: 60 * 24 * 805);
    $damaged = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 800);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $damaged)->update(['event' => 'changed']);
    $migration->up();
    acknowledgeInitialisations();

    $result = RetentionPurgeService::fromConfig(config())->purge(0);

    expect($result->failedChains)->toBe([ORGANISATION_A])
        ->and($result->securityRows)->toBe(1)
        ->and(DB::table('activity_log')->where('id', $expired)->exists())->toBeFalse()
        ->and(DB::table('activity_log')->whereIn('id', [$kept, $damaged])->count())->toBe(2);
});

it('keeps retention ranks separate for logs that share an expiry timestamp', function (): void {
    config()->set('audit.retention.keep_latest', 1);
    $age = 60 * 24 * 800;
    $oldAuth = chainRow(null, minutesAgo: $age);
    $newAuth = chainRow(null, minutesAgo: $age);
    $oldAccess = chainRow(null, minutesAgo: $age, attributes: ['log_name' => 'access']);
    $newAccess = chainRow(null, minutesAgo: $age, attributes: ['log_name' => 'access']);
    sealChains();

    $rows = DB::table('activity_log');
    $failed = [];
    $pruned = ActivityChainService::prune((clone $rows)->whereIn('id', [$oldAuth, $oldAccess]), RetentionPurgeService::fromConfig(config()), $failed);

    expect($pruned)->toBe(2)
        ->and($failed)->toBe([])
        ->and($rows->orderBy('id')->pluck('id')->map(fn (mixed $id): int => (int) $id)->all())->toBe([$newAuth, $newAccess])
        ->and(verifyChains()['exit'])->toBe(0);
});

it('acknowledges a historical break and seals new rows while preserving the original evidence', function (bool $isTail): void {
    $first = chainRow(ORGANISATION_A, minutesAgo: 20);
    $damaged = chainRow(ORGANISATION_A, minutesAgo: 15);
    if (! $isTail) {
        chainRow(ORGANISATION_A);
    }

    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $damaged)->update(['event' => 'changed']);
    $migration->up();
    chainRow(ORGANISATION_A);

    expect(app(ActivityChainService::class)->seal()['failed_chains'])->toBe([ORGANISATION_A]);
    expect(fn () => Audit::acknowledgeHistoricalBreak(ORGANISATION_A, 1, 'Reviewed', gapReviewer()))->toThrow(RuntimeException::class);
    $break = DB::table('audit_chain_evidence')->where('chain_partition', ORGANISATION_A)->where('first_position', 2);
    $break->update(['kind' => 'acknowledged-break']);
    expect(app(ActivityChainService::class)->seal()['failed_chains'])->toBe([ORGANISATION_A])
        ->and(verifyChains()['exit'])->toBe(1);
    $break->update(['kind' => 'historical-break']);
    $checkpoint = DB::table('audit_chain_evidence')->where('chain_partition', ORGANISATION_A)->where('first_position', 0);
    $digest = (clone $checkpoint)->value('digest');
    $checkpoint->update(['digest' => 'invalid']);
    expect(fn () => Audit::acknowledgeHistoricalBreak(ORGANISATION_A, 2, 'Reviewed', gapReviewer()))->toThrow(RuntimeException::class);
    $checkpoint->update(['digest' => $digest]);
    Audit::acknowledgeHistoricalBreak(strtoupper(ORGANISATION_A), 2, 'Reviewed', gapReviewer());

    if ($isTail) {
        expect((clone $checkpoint)->value('content_hash'))->toBe($break->value('digest'));
    }

    acknowledgeInitialisations();
    // The new row, both signed review entries and, after a damaged head, the initialisation entry.
    $this->travel(ActivityChainService::SEAL_DELAY_MINUTES + 1)->minutes();
    expect(sealChains())->toBe($isTail ? 4 : 3)
        ->and(DB::table('activity_log')->where('event', ActivityChainService::BREAK_REVIEW_EVENT)->sole())
        ->toMatchObject(['log_name' => 'audit', 'organisation_id' => ORGANISATION_A, 'causer_type' => (new AuthenticatableRecord)->getMorphClass()])
        ->and(verifyChains()['exit'])->toBe(0)
        ->and(verifyChains()['output'])->toContain('acknowledged historical break')
        ->and(DB::table('activity_log')->where('id', $damaged)->value('retention_digest'))->toBeNull()
        ->and(DB::table('activity_log')->where('id', $first)->exists())->toBeTrue();

    $this->travel(800)->days();
    $result = RetentionPurgeService::fromConfig(config())->purge(0);
    expect($result->failedChains)->toBe([])
        ->and($result->securityRows)->toBe($isTail ? 2 : 3)
        ->and(DB::table('activity_log')->where('id', $damaged)->exists())->toBeTrue()
        ->and(verifyChains()['exit'])->toBe(0);

    $new = chainRow(ORGANISATION_A);
    expect(sealChains())->toBe(1)->and(verifyChains()['exit'])->toBe(0);
    DB::table('activity_log')->where('id', $new)->delete();
    expect(verifyChains()['exit'])->toBe(1);
})->with(['damaged tail' => true, 'damaged interior' => false]);

it('waits for acknowledgements of every adjacent historical break', function (): void {
    config()->set('audit.chain.keyed', false);
    $damaged = [chainRow(null, minutesAgo: 20), chainRow(null)];
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->whereIn('id', $damaged)->update(['event' => 'changed']);
    $migration->up();
    chainRow(null);

    Audit::acknowledgeHistoricalBreak(null, 2, 'Reviewed', gapReviewer());
    expect(app(ActivityChainService::class)->seal()['failed_chains'])->toBe(['instance']);

    $checkpoint = DB::table('audit_chain_evidence')->where('first_position', 0)->sole();
    $manifest = "audit-holds:v1\n";
    foreach (DB::table('audit_chain_evidence')->where('first_position', '>', 0)->orderBy('first_position')->get() as $break) {
        $manifest .= "audit-chain-evidence:v1\n".expectedEvidencePayload($break, CHAIN_EVIDENCE_PAYLOAD_FIELDS)."\n"
            .expectedPayloadLine('digest', $break->digest)."\n";
    }
    expect($checkpoint->holds_digest)->toBe('sha256:v1:'.hash('sha256', $manifest));

    Audit::acknowledgeHistoricalBreak(null, 1, 'Reviewed', gapReviewer());
    $initialisedAt = now('UTC')->format('Y-m-d\\TH:i:s\\Z');
    acknowledgeInitialisations();
    $this->travel(ActivityChainService::SEAL_DELAY_MINUTES + 1)->minutes();
    // The initialisation entry waited behind the damaged head, then the new row and the three review entries.
    expect(sealChains())->toBe(5)
        ->and(Artisan::call('audit:verify', ['--json' => true]))->toBe(0)
        ->and(json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR))->toMatchArray([
            'initialisations' => ['instance' => [['organisation_id' => null, 'sequence' => 1, 'created_at' => $initialisedAt, 'is_acknowledged' => true]]],
            'warnings' => [
                'chain instance: acknowledged historical break at seal position 1',
                'chain instance: acknowledged historical break at seal position 2',
            ],
        ]);
});

it('reports a verified-prefix failure ahead of a recorded historical break', function (): void {
    $first = chainRow(null, minutesAgo: 20);
    $second = chainRow(null);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $second)->update(['event' => 'changed']);
    $migration->up();
    DB::table('activity_log')->where('id', $first)->update(['event' => 'changed']);

    expect(verifyChains()['output'])->toContain('content_hash does not match the row');
});

it('retries the evidence migration when the schema exists and the backfill rolled back', function (): void {
    $sealed = chainRow(null);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    $hasFailed = false;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasFailed): void {
        if (! $hasFailed && str_starts_with($query->sql, 'update') && str_contains($query->sql, 'retention_digest')) {
            $hasFailed = true;

            throw new RuntimeException('Simulated backfill failure.');
        }
    });

    expect(fn () => $migration->up())->toThrow(RuntimeException::class, 'Simulated backfill failure.')
        ->and(DB::table('activity_log')->where('id', $sealed)->value('retention_digest'))->toBeNull();

    expect(DB::table('activity_log')->where('event', ActivityChainService::EVIDENCE_INITIALISED_EVENT)->exists())->toBeFalse();

    $migration->up();

    expect(DB::table('activity_log')->where('id', $sealed)->value('retention_digest'))->toBeString()
        ->and(DB::table('activity_log')->where('event', ActivityChainService::EVIDENCE_INITIALISED_EVENT)->count())->toBe(1)
        ->and(DB::table('audit_chain_evidence')->where('kind', 'chain-initialisation')->count())->toBe(1)
        ->and(verifyChains()['exit'])->toBe(VerifyActivityChainCommand::PENDING_INITIALISATION);
});

it('seals one initialisation entry onto each chain the evidence migration signs, before its checkpoint', function (): void {
    $instanceRows = [chainRow(null, minutesAgo: 20), chainRow(null)];
    chainRow(ORGANISATION_A);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    $migration->up();
    $initialisedAt = now('UTC')->format('Y-m-d\TH:i:s\Z');
    $entries = DB::table('activity_log')->where('event', ActivityChainService::EVIDENCE_INITIALISED_EVENT)->orderBy('chain_partition')->get();
    $instanceEntry = $entries->firstWhere('chain_partition', '');
    $record = DB::table('audit_chain_evidence')->where('chain_partition', '')->where('kind', 'chain-initialisation')->sole();
    $report = verifyReport();

    expect($entries)->toHaveCount(2)
        ->and($instanceEntry)->toMatchObject(['log_name' => 'audit', 'chain_position' => 3, 'causer_type' => null, 'organisation_id' => null])
        ->and($instanceEntry->previous_hash)->toBe(DB::table('activity_log')->where('id', $instanceRows[1])->value('content_hash'))
        ->and(json_decode($instanceEntry->properties, true))->toEqual(['organisation_id' => null, 'rows' => 2, 'head_position' => 2])
        ->and([(int) $record->first_position, (int) $record->last_position])->toBe([CHAIN_RECORD_FLOOR + 1, 2])
        ->and(DB::table('audit_chain_evidence')->where('chain_partition', '')->where('first_position', 0)->value('last_position'))->toBe(3)
        ->and($report['exit'])->toBe(VerifyActivityChainCommand::PENDING_INITIALISATION)
        ->and($report['verified'])->toBe(5)
        ->and($report['initialisations'])->toBe([
            'instance' => [['organisation_id' => null, 'sequence' => 1, 'created_at' => $initialisedAt, 'is_acknowledged' => false]],
            ORGANISATION_A => [['organisation_id' => ORGANISATION_A, 'sequence' => 1, 'created_at' => $initialisedAt, 'is_acknowledged' => false]],
        ])
        ->and(verifyChains()['output'])->toContain("chain instance: chain evidence initialised at {$initialisedAt} (sequence 1) awaits review");

    Audit::acknowledgeChainInitialisation(null, 1, 'Upgrade from the release before chain evidence', gapReviewer());
    expect(verifyReport()['exit'])->toBe(VerifyActivityChainCommand::PENDING_INITIALISATION);
    Audit::acknowledgeChainInitialisation(strtoupper(ORGANISATION_A), 1, 'Upgrade from the release before chain evidence', gapReviewer());
    $acknowledged = verifyReport();
    $review = DB::table('activity_log')->where('event', ActivityChainService::INITIALISATION_REVIEW_EVENT)->where('chain_key', ORGANISATION_A)->sole();

    expect(json_decode($review->properties, true))->toEqual(['organisation_id' => ORGANISATION_A, 'sequence' => 1, 'reason' => 'Upgrade from the release before chain evidence']);

    expect($acknowledged['exit'])->toBe(0)
        ->and($acknowledged['initialisations']['instance'][0]['is_acknowledged'])->toBeTrue()
        ->and(DB::table('activity_log')->where('event', ActivityChainService::INITIALISATION_REVIEW_EVENT)->count())->toBe(2)
        ->and(fn () => Audit::acknowledgeChainInitialisation(null, 1, 'Again', gapReviewer()))->toThrow(RuntimeException::class);

    DB::table('activity_log')->where('id', $instanceEntry->id)->delete();

    expect(verifyChains())->toMatchArray(['exit' => 1])
        ->and(verifyChains()['output'])->toContain('chain instance: the end of the chain does not match its seal checkpoint');
});

it('requires a reason, a stored reviewer and an authentic record to acknowledge a chain initialisation', function (): void {
    chainRow(null);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    $migration->up();
    $record = DB::table('audit_chain_evidence')->where('kind', 'chain-initialisation');

    expect(fn () => Audit::acknowledgeChainInitialisation(null, 1, ' ', gapReviewer()))->toThrow(InvalidArgumentException::class, 'requires a reason and a stored reviewer')
        ->and(fn () => Audit::acknowledgeChainInitialisation(null, 0, 'Reviewed', gapReviewer()))->toThrow(InvalidArgumentException::class)
        ->and(fn () => Audit::acknowledgeChainInitialisation('not-a-uuid', 1, 'Reviewed', gapReviewer()))->toThrow(InvalidArgumentException::class)
        ->and(fn () => Audit::acknowledgeChainInitialisation(null, 2, 'Reviewed', gapReviewer()))->toThrow(RuntimeException::class);

    $checkpoint = DB::table('audit_chain_evidence')->where('first_position', 0);
    $digest = (clone $checkpoint)->value('digest');
    (clone $checkpoint)->update(['digest' => 'invalid']);
    expect(fn () => Audit::acknowledgeChainInitialisation(null, 1, 'Reviewed', gapReviewer()))->toThrow(RuntimeException::class, 'no authenticated chain initialisation');
    (clone $checkpoint)->update(['digest' => $digest]);

    (clone $record)->update(['created_at' => '2000-01-01 00:00:00']);

    expect(fn () => Audit::acknowledgeChainInitialisation(null, 1, 'Reviewed', gapReviewer()))->toThrow(RuntimeException::class)
        ->and(verifyChains())->toMatchArray(['exit' => 1])
        ->and(DB::table('activity_log')->where('event', ActivityChainService::INITIALISATION_REVIEW_EVENT)->exists())->toBeFalse();
});

it('reports a re-run of the evidence migration over a log rebuilt by a database writer', function (bool $hasEarlierInitialisation, bool $damagesHead): void {
    $held = chainRow(null, 'held evidence', minutesAgo: 60 * 24 * 800);
    $middle = chainRow(null, 'middle', minutesAgo: 60 * 24 * 10);
    $tail = chainRow(null, 'tail', minutesAgo: 10);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';

    if ($hasEarlierInitialisation) {
        // An install upgraded from a release without chain evidence, reviewed after the upgrade.
        $migration->down();
        $migration->up();
        acknowledgeInitialisations();
    }

    Audit::placeLegalHold([DB::table('activity_log')->where('id', $held)->value('public_id')], now('UTC')->addYears(5));
    expect(verifyChains()['exit'])->toBe(0);
    $this->travel(1)->hour();

    // Database write access only: no key. The newest entries go, so does the hold.
    DB::table('audit_chain_evidence')->delete();
    DB::table('activity_log')->where('id', '>=', $tail)->delete();
    DB::table('activity_log')->update(['retention_digest' => null, 'retain_until' => null]);

    if ($damagesHead) {
        DB::table('activity_log')->where('id', $middle)->update(['event' => 'changed']);
    }

    expect(verifyChains()['exit'])->toBe(1);

    $migration->up();
    $rebuiltAt = now('UTC')->format('Y-m-d\TH:i:s\Z');

    if ($damagesHead) {
        // The unsealed entry goes too, and a single review of the break would have hidden the rebuild.
        DB::table('activity_log')->where('event', ActivityChainService::EVIDENCE_INITIALISED_EVENT)->delete();
        Audit::acknowledgeHistoricalBreak(null, 2, 'Reviewed', gapReviewer());
    }

    $report = verifyReport();

    expect($report['exit'])->toBe(VerifyActivityChainCommand::PENDING_INITIALISATION)
        ->and($report['initialisations']['instance'])->toBe([['organisation_id' => null, 'sequence' => 1, 'created_at' => $rebuiltAt, 'is_acknowledged' => false]])
        ->and($report['warnings'])->toContain("chain instance: chain evidence initialised at {$rebuiltAt} (sequence 1) awaits review");

    // The retention job leaves the chain alone until the review, so the formerly held entry survives.
    $purge = RetentionPurgeService::fromConfig(config())->purge(0);
    expect($purge->failedChains)->toBe(['instance'])
        ->and(DB::table('activity_log')->where('id', $held)->exists())->toBeTrue();

    // Removing the signed record of the rebuild breaks the checkpoint.
    DB::table('audit_chain_evidence')->where('kind', 'chain-initialisation')->delete();
    expect(verifyChains())->toMatchArray(['exit' => 1])
        ->and(verifyChains()['output'])->toContain('chain instance: the end of the chain does not match its seal checkpoint');
})->with([
    'fresh install' => [false, false],
    'upgraded install' => [true, false],
    'damaged head' => [false, true],
]);

it('holds a chain the seal restarts after every seal column and its evidence were cleared for review', function (): void {
    $held = chainRow(null, 'held evidence', minutesAgo: 60 * 24 * 800);
    chainRow(null, 'middle', minutesAgo: 60 * 24 * 10);
    $tail = chainRow(null, 'tail', minutesAgo: 30);
    expect(sealChains())->toBe(3);
    $start = DB::table('audit_chain_evidence')->where('kind', 'chain-start')->sole();
    Audit::placeLegalHold([DB::table('activity_log')->where('id', $held)->value('public_id')], now('UTC')->addYears(5));
    $report = verifyReport();

    // A first seal soon after the oldest entry is an ordinary start.
    expect($report['exit'])->toBe(0)
        ->and($report['starts'])->toBe(['instance' => [['organisation_id' => null, 'sequence' => 1, 'created_at' => Carbon\Carbon::parse($start->created_at, 'UTC')->format('Y-m-d\TH:i:s\Z')]]])
        ->and($report['initialisations'])->toBe([])
        ->and($report['warnings'])->toBe([]);

    // Database write access only: the start record cannot go alone.
    DB::table('audit_chain_evidence')->where('kind', 'chain-start')->delete();
    expect(verifyChains()['exit'])->toBe(1);

    // Every seal column and all evidence go, and the next scheduled seal signs the rows as a new chain.
    $this->travel(1)->hour();
    DB::table('audit_chain_evidence')->delete();
    DB::table('activity_log')->where('id', $tail)->delete();
    DB::table('activity_log')->update(array_fill_keys(['chain_position', 'content_hash', 'previous_hash', 'previous_created_at', 'personal_salt', 'personal_digest', 'retention_digest', 'retain_until'], null));
    expect(app(ActivityChainService::class)->seal()['sealed'])->toBe(2);
    $restartedAt = now('UTC')->format('Y-m-d\TH:i:s\Z');
    $restarted = verifyReport();

    expect($restarted['exit'])->toBe(VerifyActivityChainCommand::PENDING_INITIALISATION)
        ->and($restarted['starts'])->toBe([])
        ->and($restarted['initialisations']['instance'])->toBe([['organisation_id' => null, 'sequence' => 1, 'created_at' => $restartedAt, 'is_acknowledged' => false]])
        ->and($restarted['warnings'])->toContain("chain instance: chain evidence initialised at {$restartedAt} (sequence 1) awaits review")
        ->and(RetentionPurgeService::fromConfig(config())->purge(0)->failedChains)->toBe(['instance'])
        ->and(DB::table('activity_log')->where('id', $held)->exists())->toBeTrue();

    // After the reviewed acknowledgement the chain is silent and the retention job resumes.
    Audit::acknowledgeChainInitialisation(null, 1, 'Scheduler outage, compared with the export', gapReviewer());
    $reviewed = verifyReport();

    expect($reviewed['exit'])->toBe(0)
        ->and($reviewed['warnings'])->toBe([])
        ->and(RetentionPurgeService::fromConfig(config())->purge(0)->failedChains)->toBe([])
        ->and(DB::table('activity_log')->where('id', $held)->exists())->toBeFalse();
});

it('holds a reset chain for review when young rows in front delay the old ones past the first seal', function (): void {
    $held = chainRow(null, 'held evidence', minutesAgo: 60 * 24 * 800);
    chainRow(null, 'middle', minutesAgo: 60 * 24 * 10);
    expect(sealChains())->toBe(2);
    Audit::placeLegalHold([DB::table('activity_log')->where('id', $held)->value('public_id')], now('UTC')->addYears(5));
    $this->travel(1)->hour();

    // Database write access only: clear the chain, then put two young rows in front of the old ones.
    $columns = ['chain_position', 'content_hash', 'previous_hash', 'previous_created_at', 'personal_salt', 'personal_digest', 'retention_digest', 'retain_until'];
    DB::table('audit_chain_evidence')->delete();
    DB::table('activity_log')->update(array_fill_keys($columns, null));
    $old = DB::table('activity_log')->orderBy('id')->get()->map(fn (stdClass $row): array => (array) $row)->all();
    DB::table('activity_log')->delete();
    chainRow(null, 'front', minutesAgo: 10);
    chainRow(null, 'fresh', minutesAgo: 1);

    foreach ($old as $row) {
        unset($row['id'], $row['chain_partition']);
        DB::table('activity_log')->insert($row);
    }

    // The first seal stops at the young row and records an ordinary start.
    expect(app(ActivityChainService::class)->seal()['sealed'])->toBe(1)
        ->and(DB::table('audit_chain_evidence')->where('kind', 'chain-start')->exists())->toBeTrue();

    $this->travel(1)->hour();
    expect(app(ActivityChainService::class)->seal()['sealed'])->toBe(3);
    $report = verifyReport();

    expect($report['exit'])->toBe(VerifyActivityChainCommand::PENDING_INITIALISATION)
        ->and($report['initialisations']['instance'][0]['is_acknowledged'])->toBeFalse()
        ->and(RetentionPurgeService::fromConfig(config())->purge(0)->failedChains)->toBe(['instance'])
        ->and(DB::table('activity_log')->where('description', 'held evidence')->exists())->toBeTrue();

    // Further seals add no second pending record while one awaits review.
    chainRow(null, 'later', minutesAgo: 60 * 24);
    expect(app(ActivityChainService::class)->seal()['sealed'])->toBe(1)
        ->and(DB::table('audit_chain_evidence')->where('kind', 'chain-initialisation')->count())->toBe(1);
});

it('keeps listing later chain records after one of them fails verification', function (): void {
    chainRow(null);
    expect(app(ActivityChainService::class)->seal()['sealed'])->toBe(1);
    // A backdated entry after the start leaves a pending initialisation as the second record.
    chainRow(null, minutesAgo: 60 * 24);
    expect(app(ActivityChainService::class)->seal()['sealed'])->toBe(1);
    DB::table('audit_chain_evidence')->where('kind', 'chain-start')->update(['created_at' => '2000-01-01 00:00:00']);
    $report = verifyReport();

    expect($report['breaks'])->toBe(['instance' => 'the chain start or initialisation record does not verify'])
        ->and(array_column($report['initialisations']['instance'], 'sequence'))->toBe([2]);
});

it('keeps an empty initialisation map a JSON object', function (): void {
    chainRow(null);
    sealChains();
    Artisan::call('audit:verify', ['--json' => true]);

    expect(Artisan::output())->toContain('"initialisations":{}')->toContain('"starts":{"instance":[');
});

it('starts a chain without review when its first seal follows the oldest entry in time', function (): void {
    chainRow(ORGANISATION_A, minutesAgo: ActivityChainService::UNSEALED_WARNING_MINUTES - 1);
    expect(app(ActivityChainService::class)->seal()['sealed'])->toBe(1);
    chainRow(ORGANISATION_B, minutesAgo: ActivityChainService::UNSEALED_WARNING_MINUTES + 1);
    expect(app(ActivityChainService::class)->seal()['sealed'])->toBe(1);

    expect(DB::table('audit_chain_evidence')->where('chain_partition', ORGANISATION_A)->where('kind', 'chain-start')->exists())->toBeTrue()
        ->and(DB::table('audit_chain_evidence')->where('chain_partition', ORGANISATION_B)->where('kind', 'chain-initialisation')->exists())->toBeTrue()
        ->and(verifyReport()['exit'])->toBe(VerifyActivityChainCommand::PENDING_INITIALISATION);
});

it('resumes the evidence migration after the backfill committed and the migration was not recorded', function (?string $organisationId): void {
    foreach (range(1, 8) as $entry) {
        chainRow($organisationId, minutesAgo: 20 - $entry);
    }
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    $migration->up();
    acknowledgeInitialisations();
    $evidence = DB::table('audit_chain_evidence')->orderBy('chain_partition')->orderBy('first_position')->get()->all();

    $migration->up();

    expect(DB::table('audit_chain_evidence')->orderBy('chain_partition')->orderBy('first_position')->get()->all())->toEqual($evidence)
        ->and(verifyChains()['exit'])->toBe(0);
})->with(['instance' => [null], 'organisation' => ['0193a3b0-7c1d-7000-8000-000000000001']]);

it('resumes the evidence migration when a partition carries a recorded historical break', function (): void {
    chainRow(null, minutesAgo: 20);
    $second = chainRow(null);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $second)->update(['event' => 'changed']);
    $migration->up();

    expect(fn () => $migration->up())->not->toThrow(RuntimeException::class);
});

it('resumes the evidence migration only while its historical receipts and retention signatures verify', function (?Closure $damage): void {
    chainRow(null, minutesAgo: 30);
    $missing = chainRow(null, minutesAgo: 20);
    $last = chainRow(null);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $missing)->delete();
    $migration->up();
    expect(DB::table('audit_chain_evidence')->where('kind', 'historical-gap')->count())->toBe(1);

    if ($damage === null) {
        expect(fn () => $migration->up())->not->toThrow(RuntimeException::class);

        return;
    }

    $damage($last);

    expect(fn () => $migration->up())->toThrow(RuntimeException::class, 'does not verify against the activity rows');
})->with([
    'authentic history' => [null],
    'altered gap receipt' => [fn (int $last) => DB::table('audit_chain_evidence')->where('kind', 'historical-gap')->update(['last_position' => 3])],
    'deleted gap receipt' => [fn (int $last) => DB::table('audit_chain_evidence')->where('kind', 'historical-gap')->delete()],
    'altered retention signature' => [fn (int $last) => DB::table('activity_log')->where('id', $last)->update(['retain_until' => '2099-01-01 00:00:00'])],
]);

it('refuses to resume the evidence migration when a partition holds receipts without a checkpoint', function (): void {
    chainRow(null);
    $rows = [chainRow(ORGANISATION_A, minutesAgo: 30), chainRow(ORGANISATION_A, minutesAgo: 20), chainRow(ORGANISATION_A)];
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $rows[1])->delete();
    $migration->up();
    DB::table('activity_log')->where('chain_key', ORGANISATION_A)->delete();
    DB::table('audit_chain_evidence')->where('chain_partition', ORGANISATION_A)->where('first_position', 0)->delete();

    // The historical gap and the initialisation record.
    expect(DB::table('audit_chain_evidence')->where('chain_partition', ORGANISATION_A)->count())->toBe(2)
        ->and(fn () => $migration->up())->toThrow(RuntimeException::class, 'chain '.ORGANISATION_A.': the seal checkpoint is missing');
});

it('resumes the evidence migration over a blocked partition only while it is covered before the break and through the checkpoint', function (?string $damage): void {
    $rows = [chainRow(null, minutesAgo: 40), chainRow(null, minutesAgo: 30), chainRow(null, minutesAgo: 20), chainRow(null)];
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $rows[2])->update(['event' => 'changed']);
    $migration->up();
    expect(DB::table('audit_chain_evidence')->where('kind', 'historical-break')->value('first_position'))->toBe(3);

    if ($damage === null) {
        expect(fn () => $migration->up())->not->toThrow(RuntimeException::class);

        return;
    }

    DB::table('activity_log')->where('id', $damage === 'before the break' ? $rows[1] : $rows[3])->delete();

    expect(fn () => $migration->up())->toThrow(RuntimeException::class, 'does not verify against the activity rows: chain instance: ');
})->with(['intact' => [null], 'row missing before the break' => ['before the break'], 'head missing after the break' => ['after the break']]);

it('refuses to resume the evidence migration when a historical break record does not verify', function (): void {
    $rows = [chainRow(null, minutesAgo: 40), chainRow(null, minutesAgo: 30), chainRow(null, minutesAgo: 20), chainRow(null)];
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->whereIn('id', [$rows[1], $rows[2]])->update(['event' => 'changed']);
    $migration->up();
    DB::table('audit_chain_evidence')->where('kind', 'historical-break')->update(['created_at' => '2000-01-01 00:00:00']);
    DB::table('activity_log')->where('id', $rows[3])->update(['event' => 'changed']);

    expect(DB::table('audit_chain_evidence')->where('kind', 'historical-break')->count())->toBe(2)
        ->and(fn () => $migration->up())->toThrow(RuntimeException::class, 'rows: chain instance: seal position 2: the historical break record does not verify.');
});

it('refuses to resume the evidence migration when the damaged head of a blocked partition is gone', function (int $deleted): void {
    $rows = [chainRow(null, minutesAgo: 30), chainRow(null, minutesAgo: 20), chainRow(null)];
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $rows[2])->update(['event' => 'changed']);
    $migration->up();
    expect(DB::table('audit_chain_evidence')->where('first_position', 0)->value('content_hash'))->toBe('')
        ->and(fn () => $migration->up())->not->toThrow(RuntimeException::class);

    DB::table('activity_log')->whereIn('id', array_slice($rows, -$deleted))->delete();

    expect(fn () => $migration->up())->toThrow(RuntimeException::class, 'rows: chain instance: the end of the chain does not match its seal checkpoint.');
})->with(['the head' => [1], 'every row' => [3]]);

it('resumes the evidence migration after historical findings were acknowledged', function (string $finding): void {
    $rows = [chainRow(null, minutesAgo: 40), chainRow(null, minutesAgo: 30), chainRow(null, minutesAgo: 20), chainRow(null)];
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();

    if ($finding === 'gap') {
        DB::table('activity_log')->where('id', $rows[1])->delete();
    } else {
        DB::table('activity_log')->where('id', $rows[1])->update(['event' => 'changed']);
    }

    $migration->up();
    $finding === 'gap' ? Audit::acknowledgeHistoricalGap(null, 2, 'Reviewed', gapReviewer()) : Audit::acknowledgeHistoricalBreak(null, 2, 'Reviewed', gapReviewer());

    expect(DB::table('audit_chain_evidence')->where('kind', "acknowledged-{$finding}")->count())->toBe(1)
        ->and(verifyReport()['historical_gaps'])->toBe(1)
        ->and(fn () => $migration->up())->not->toThrow(RuntimeException::class);
})->with(['gap', 'break']);

it('inventories a missing chain start as a historical gap without a previous hash', function (): void {
    $first = chainRow(null, minutesAgo: 20);
    chainRow(null);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $first)->delete();
    $migration->up();

    $gap = DB::table('audit_chain_evidence')->where('kind', 'historical-gap')->sole();

    expect([$gap->first_position, $gap->last_position, $gap->previous_hash])->toBe([1, 1, null])
        ->and(fn () => $migration->up())->not->toThrow(RuntimeException::class);
});

it('refuses to resume the evidence migration when a checkpoint does not verify', function (): void {
    chainRow(null);
    sealChains();
    DB::table('audit_chain_evidence')->update(['last_position' => 99]);

    expect(fn () => ActivityChainService::initialiseEvidence())->toThrow(RuntimeException::class, 'does not verify against the activity rows');
});

it('refuses to initialise evidence on activity rows that already carry retention state', function (): void {
    chainRow(null);
    sealChains();
    DB::table('audit_chain_evidence')->delete();

    expect(fn () => ActivityChainService::initialiseEvidence())->toThrow(RuntimeException::class, 'already initialised');
});

it('backfills retention signatures in bounded writes when history spans multiple pages', function (): void {
    foreach (range(1, 501) as $entry) {
        chainRow(null);
    }

    expect(sealChains())->toBe(501);
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    $updates = 0;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$updates): void {
        if (str_starts_with($query->sql, 'update') && str_contains($query->sql, 'retention_digest') && str_contains($query->sql, ' case ')) {
            $updates++;
        }
    });

    $migration->up();

    // 501 signed rows and the sealed initialisation entry.
    expect($updates)->toBe(3)
        ->and(DB::table('activity_log')->whereNotNull('retention_digest')->count())->toBe(502)
        ->and(verifyChains()['output'])->toContain('Verified 502 rows');
});

it('accepts only authenticated historical gap acknowledgements and still checks later rows', function (?string $organisationId): void {
    // Inside the general retention floor, no purge could have removed the row.
    $prior = chainRow($organisationId, minutesAgo: 60 * 24 * 41);
    $first = chainRow($organisationId, minutesAgo: 60 * 24 * 40);
    $second = chainRow($organisationId, minutesAgo: 60 * 24 * 39);
    $third = chainRow($organisationId);
    sealChains();
    $priorHash = DB::table('activity_log')->where('id', $prior)->value('content_hash');
    $missingDate = DB::table('activity_log')->where('id', $first)->value('created_at');
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $first)->delete();
    $migration->up();

    $gap = DB::table('audit_chain_evidence')->where('kind', 'historical-gap')->sole();
    expect(verifyChains())->toMatchArray(['exit' => 1])
        ->and(verifyChains()['output'])->toContain('historical gap at seal positions 2-2 awaits review')
        ->and(ActivityChainService::blockedPartitions(DB::connection(), 'activity_log'))->toBe([$organisationId ?? '' => true])
        ->and($gap->previous_hash)->toBe($priorHash)
        ->and($gap->created_at)->toBe($missingDate)
        ->and(fn () => Audit::acknowledgeHistoricalGap($organisationId, 3, 'Reviewed', gapReviewer()))->toThrow(RuntimeException::class);

    Audit::acknowledgeHistoricalGap($organisationId === null ? null : strtoupper($organisationId), 2, 'Reviewed', gapReviewer());

    expect(verifyChains()['output'])->toContain('Verified 4 rows; 0 gaps consistent with retention; 1 historical gaps.');
    DB::table('activity_log')->where('id', $third)->update(['description' => 'Changed']);
    expect(verifyChains()['output'])->toContain('personal data changed after the row was sealed');
    DB::table('activity_log')->where('id', $second)->delete();
    expect(verifyChains()['exit'])->toBe(1);
})->with(['instance' => null, 'organisation' => ORGANISATION_A]);

/** @return array<string, mixed> */
function verifyReport(): array
{
    $exitCode = Artisan::call('audit:verify', ['--json' => true]);

    return [...json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR), 'exit' => $exitCode];
}

it('reports a pre-upgrade purge gap at the chain start for review and verifies after one reviewed acknowledgement', function (?string $organisationId): void {
    config()->set('audit.retention_days', 400);
    $ids = [];

    foreach (range(1, 120) as $entry) {
        $ids[] = chainRow($organisationId, minutesAgo: $entry <= 10 ? 60 * 24 * 800 + 200 - $entry : 200 - $entry);
    }

    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    // The purge before the evidence table removed the oldest rows without a receipt.
    DB::table('activity_log')->whereIn('id', array_slice($ids, 0, 10))->delete();
    $migration->up();
    acknowledgeInitialisations();
    $chainName = $organisationId ?? 'instance';
    $report = verifyReport();

    // Awaiting review is its own category: verification continues past it and still fails.
    expect([$report['exit'], $report['verified'], $report['gaps'], $report['historical_gaps'], $report['breaks']])->toBe([1, 111, 0, 1, []])
        ->and($report['reviews'])->toBe([$chainName => [['organisation_id' => $organisationId, 'first_position' => 1, 'last_position' => 10, 'predates_retention_floors' => true]]])
        ->and(verifyChains()['output'])->toContain("chain {$chainName}: historical gap at seal positions 1-10 awaits review (predates every retention floor)");

    config()->set(['audit.retention_days' => 801, 'audit.security_retention_days' => 801]);
    expect(verifyReport()['reviews'][$chainName][0]['predates_retention_floors'])->toBeFalse()
        ->and(verifyChains()['output'])->toContain('historical gap at seal positions 1-10 awaits review'.PHP_EOL);

    Audit::acknowledgeHistoricalGaps($organisationId, [1], 'Matches the purge log of the old release.', gapReviewer());
    $report = verifyReport();
    Artisan::call('audit:verify', ['--json' => true]);
    // Empty maps stay JSON objects for monitoring parsers.
    expect(Artisan::output())->toContain('"breaks":{},"reviews":{}')->toContain('"starts":{}');

    expect([$report['exit'], $report['verified'], $report['gaps'], $report['historical_gaps'], $report['breaks'], $report['reviews']])->toBe([0, 111, 0, 1, [], []])
        ->and(DB::table('activity_log')->where('event', 'historical-gaps-acknowledged')->sole())
        ->log_name->toBe('audit')
        ->organisation_id->toBe($organisationId)
        ->chain_key->toBe($organisationId)
        ->schema_version->toEqual(Activity::currentSchemaVersion())
        ->updated_at->not->toBeNull()
        ->properties->json()->organisation_id->toBe($organisationId)
        ->properties->json()->toMatchArray(['organisation_id' => $organisationId, 'gaps' => [['first_position' => 1, 'last_position' => 10]], 'reason' => 'Matches the purge log of the old release.']);
})->with(['instance' => null, 'organisation' => ORGANISATION_A]);

it('acknowledges only the listed gaps of a chain in one reviewed step', function (): void {
    $ids = [];

    foreach (range(1, 6) as $entry) {
        $ids[] = chainRow(ORGANISATION_A, minutesAgo: $entry <= 4 ? 60 * 24 * (800 - $entry) : 60 * 24 * (10 - $entry));
    }

    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->whereIn('id', [$ids[0], $ids[2], $ids[4]])->delete();
    $migration->up();

    expect(array_column(verifyReport()['reviews'][ORGANISATION_A], 'first_position'))->toBe([1, 3, 5])
        ->and(fn () => Audit::acknowledgeHistoricalGaps(ORGANISATION_A, [], 'Reviewed', gapReviewer()))->toThrow(InvalidArgumentException::class)
        ->and(fn () => Audit::acknowledgeHistoricalGaps(ORGANISATION_A, [1, 1], 'Reviewed', gapReviewer()))->toThrow(InvalidArgumentException::class)
        ->and(fn () => Audit::acknowledgeHistoricalGaps(ORGANISATION_A, [1], ' ', gapReviewer()))->toThrow(InvalidArgumentException::class)
        ->and(fn () => Audit::acknowledgeHistoricalGaps(ORGANISATION_A, [1, 0], 'Reviewed', gapReviewer()))->toThrow(InvalidArgumentException::class)
        // A position without an awaiting gap fails the whole step.
        ->and(fn () => Audit::acknowledgeHistoricalGaps(ORGANISATION_A, [1, 2], 'Reviewed', gapReviewer()))->toThrow(RuntimeException::class)
        ->and(DB::table('audit_chain_evidence')->where('kind', 'acknowledged-gap')->count())->toBe(0);

    $reviewer = AuthenticatableRecord::query()->create(['name' => 'Reviewer']);
    Audit::acknowledgeHistoricalGaps(ORGANISATION_A, [1, 3], 'Reviewed against the archive', $reviewer);
    $entry = DB::table('activity_log')->where('event', 'historical-gaps-acknowledged')->sole();

    expect(verifyReport())->toMatchArray(['exit' => 1, 'breaks' => [], 'reviews' => [ORGANISATION_A => [['organisation_id' => ORGANISATION_A, 'first_position' => 5, 'last_position' => 5, 'predates_retention_floors' => false]]]])
        ->and([$entry->causer_type, (string) $entry->causer_id])->toBe([$reviewer->getMorphClass(), (string) $reviewer->getKey()])
        ->and(json_decode((string) $entry->properties, true)['gaps'])->toEqual([['first_position' => 1, 'last_position' => 1], ['first_position' => 3, 'last_position' => 3]]);
});

/** One historical gap at seal position 1 of the chain, inventoried by the evidence migration. */
function chainWithHistoricalGap(?string $organisationId): void
{
    $first = chainRow($organisationId, minutesAgo: 60 * 24 * 801);
    chainRow($organisationId, minutesAgo: 60 * 24 * 800);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $first)->delete();
    $migration->up();
}

it('writes the review entry even when the product suppresses activity logging', function (): void {
    chainWithHistoricalGap(null);
    config()->set('activitylog.enabled', false);

    Audit::acknowledgeHistoricalGap(null, 1, 'Reviewed', gapReviewer());

    expect(DB::table('activity_log')->where('event', 'historical-gaps-acknowledged')->count())->toBe(1);
});

it('rolls the acknowledgement back when its review entry cannot be written', function (): void {
    chainWithHistoricalGap(null);
    $reviewer = gapReviewer();
    DB::connection()->beforeExecuting(function (string $sql): void {
        if (str_starts_with(strtolower($sql), 'insert into') && str_contains($sql, 'activity_log')) {
            throw new RuntimeException('Simulated entry failure.');
        }
    });

    expect(fn () => Audit::acknowledgeHistoricalGap(null, 1, 'Reviewed', $reviewer))->toThrow(RuntimeException::class, 'Simulated entry failure.')
        ->and(DB::table('audit_chain_evidence')->where('first_position', 1)->value('kind'))->toBe('historical-gap');
});

it('records the explicit reviewer even inside a credential context', function (): void {
    chainWithHistoricalGap(null);
    $reviewer = gapReviewer();
    $credentialOwner = AuthenticatableRecord::query()->create(['name' => 'Credential owner']);
    AuditContext::bindCredential(new AuditActorData($credentialOwner, 'api_key', '0193a3b0-7c1d-7000-8000-0000000000a1', 'qk_live_ab12', 'usr_01JDZCREATOR'));

    Audit::acknowledgeHistoricalGap(null, 1, 'Reviewed', $reviewer);
    $entry = DB::table('activity_log')->where('event', 'historical-gaps-acknowledged')->sole();

    $uuidReviewer = UuidKeyedRecord::query()->create(['name' => 'Reviewer']);
    chainWithHistoricalGap(ORGANISATION_A);
    Audit::acknowledgeHistoricalGap(ORGANISATION_A, 1, 'Reviewed', $uuidReviewer);

    expect((string) $entry->causer_id)->toBe((string) $reviewer->getKey())
        ->and(DB::table('activity_log')->where('event', 'historical-gaps-acknowledged')->where('organisation_id', ORGANISATION_A)->value('causer_morph_uuid'))->toBe(strtolower($uuidReviewer->getKey()))
        ->and(fn () => Audit::acknowledgeHistoricalGap(null, 1, 'Reviewed', new AuthenticatableRecord(['name' => 'Unsaved'])))->toThrow(InvalidArgumentException::class);
});

it('keeps the review entry of an instance gap in the instance chain', function (): void {
    chainWithHistoricalGap(null);
    app()->instance(OrganisationResolverContract::class, new FakeOrganisationResolver(ORGANISATION_A));

    Audit::acknowledgeHistoricalGap(null, 1, 'Reviewed', gapReviewer());
    $entry = DB::table('activity_log')->where('event', 'historical-gaps-acknowledged')->sole();

    expect([$entry->organisation_id, $entry->chain_key])->toBe([null, null]);
});

it('refuses positions that are not positive integers', function (mixed $position): void {
    chainWithHistoricalGap(null);

    expect(fn () => Audit::acknowledgeHistoricalGaps(null, [$position], 'Reviewed', gapReviewer()))->toThrow(InvalidArgumentException::class)
        ->and(DB::table('audit_chain_evidence')->where('kind', 'acknowledged-gap')->count())->toBe(0);
})->with(['true' => [true], 'numeric string' => ['1'], 'float' => [1.0]]);

it('counts reviewed historical gaps apart from retention gaps', function (): void {
    $missing = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 803, attributes: ['log_name' => 'general']);
    chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 802, attributes: ['log_name' => 'general', 'retain_until' => now('UTC')->addYear()->format('Y-m-d H:i:s')]);
    $purged = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 801, attributes: ['log_name' => 'general']);
    chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 10, attributes: ['log_name' => 'general']);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $missing)->delete();
    $migration->up();
    acknowledgeInitialisations();
    Audit::acknowledgeHistoricalGap(ORGANISATION_A, 1, 'Reviewed', gapReviewer());
    RetentionPurgeService::fromConfig(config())->purge(365);

    expect(DB::table('activity_log')->where('id', $purged)->exists())->toBeFalse()
        ->and(verifyReport())->toMatchArray(['exit' => 0, 'gaps' => 1, 'historical_gaps' => 1])
        ->and(verifyChains()['output'])->toContain('1 gaps consistent with retention; 1 historical gaps.');
});

it('applies the secret floor to the review entry', function (): void {
    chainWithHistoricalGap(null);

    Audit::acknowledgeHistoricalGap(null, 1, 'Pasted from the old log: Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123', gapReviewer());
    $properties = json_decode((string) DB::table('activity_log')->where('event', 'historical-gaps-acknowledged')->value('properties'), true);

    expect($properties['reason'])->toBe(SecretAttributeFloorService::REDACTED)
        ->and(json_encode($properties))->not->toContain('abcdefghijklmnopqrstuvwxyz0123');
});

it('refuses a reviewer that is not stored', function (Closure $reviewer): void {
    chainWithHistoricalGap(null);

    expect(fn () => Audit::acknowledgeHistoricalGap(null, 1, 'Reviewed', $reviewer()))->toThrow(InvalidArgumentException::class)
        ->and(DB::table('audit_chain_evidence')->where('kind', 'acknowledged-gap')->count())->toBe(0)
        ->and(DB::table('activity_log')->where('event', 'historical-gaps-acknowledged')->count())->toBe(0);
})->with([
    'unsaved with an assigned key' => [fn (): AuthenticatableRecord => (new AuthenticatableRecord(['name' => 'Unsaved']))->forceFill(['id' => 4242])],
    'deleted' => [function (): AuthenticatableRecord {
        $reviewer = gapReviewer();
        DB::table('integer_keyed_records')->where('id', $reviewer->getKey())->delete();

        return $reviewer;
    }],
]);

it('classifies the checkpoint interval like the row walk after a purge empties a reviewed chain', function (?string $organisationId): void {
    $ids = [];

    foreach (range(1, 3) as $entry) {
        $ids[] = chainRow($organisationId, minutesAgo: 60 * 24 * (800 - $entry), attributes: ['log_name' => 'general']);
    }

    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $ids[0])->delete();
    $migration->up();
    acknowledgeInitialisations();
    Audit::acknowledgeHistoricalGap($organisationId, 1, 'Reviewed', gapReviewer());
    expect(verifyReport())->toMatchArray(['exit' => 0, 'gaps' => 0, 'historical_gaps' => 1]);

    RetentionPurgeService::fromConfig(config())->purge(365);

    expect(DB::table('activity_log')->whereIn('id', $ids)->count())->toBe(0)
        ->and(verifyReport())->toMatchArray(['exit' => 0, 'gaps' => 0, 'historical_gaps' => 1]);
})->with(['instance' => null, 'organisation' => ORGANISATION_A]);

it('counts a purged tail as retention when an earlier gap of the chain was reviewed', function (): void {
    $missing = chainRow(null, minutesAgo: 60 * 24 * 803, attributes: ['log_name' => 'general']);
    chainRow(null, minutesAgo: 60 * 24 * 802, attributes: ['log_name' => 'general', 'retain_until' => now('UTC')->addYear()->format('Y-m-d H:i:s')]);
    $tail = chainRow(null, minutesAgo: 60 * 24 * 801, attributes: ['log_name' => 'general']);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $missing)->delete();
    $migration->up();
    acknowledgeInitialisations();
    Audit::acknowledgeHistoricalGap(null, 1, 'Reviewed', gapReviewer());
    RetentionPurgeService::fromConfig(config())->purge(365);

    expect(DB::table('activity_log')->where('id', $tail)->exists())->toBeFalse()
        ->and(verifyReport())->toMatchArray(['exit' => 0, 'gaps' => 1, 'historical_gaps' => 1]);
});

it('checks the reviewer on the write connection, not a lagging read replica', function (): void {
    chainWithHistoricalGap(null);
    $reviewer = gapReviewer();
    // A replica that has not received the reviewer yet.
    $replica = new PDO('sqlite::memory:');
    $replica->exec('create table integer_keyed_records (id integer primary key, name varchar)');
    DB::connection($reviewer->getConnectionName())->setReadPdo($replica);

    Audit::acknowledgeHistoricalGap(null, 1, 'Reviewed', $reviewer);
    DB::connection($reviewer->getConnectionName())->setReadPdo(null);

    expect(DB::table('audit_chain_evidence')->where('first_position', 1)->value('kind'))->toBe('acknowledged-gap');
});

it('classifies a purged tail only from evidence inside the verified checkpoint interval', function (): void {
    chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 801, attributes: ['log_name' => 'general']);
    chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 800, attributes: ['log_name' => 'general']);
    sealChains();
    RetentionPurgeService::fromConfig(config())->purge(365);
    // Stray evidence beyond the checkpoint passed no receipt verification.
    DB::table('audit_chain_evidence')->insert([
        'activity_table' => 'activity_log', 'chain_partition' => ORGANISATION_A, 'first_position' => 99, 'last_position' => 99,
        'content_hash' => 'sha256:v1:'.str_repeat('a', 64), 'created_at' => now('UTC'), 'kind' => 'acknowledged-gap', 'digest' => 'unchecked',
    ]);

    expect(verifyReport())->toMatchArray(['exit' => 0, 'gaps' => 1, 'historical_gaps' => 0]);
});

it('keeps verifying and sealing after a later purge removes the rest of a reviewed legacy chain', function (?string $organisationId): void {
    $ids = [];

    foreach (range(1, 5) as $entry) {
        $ids[] = chainRow($organisationId, minutesAgo: $entry <= 2 ? 60 * 24 * (800 - $entry) : 60 * 24 * (500 - $entry), attributes: ['log_name' => 'general']);
    }

    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->whereIn('id', array_slice($ids, 0, 2))->delete();
    $migration->up();

    expect(RetentionPurgeService::fromConfig(config())->purge(365)->failedChains)->toBe([$organisationId ?? 'instance']);

    acknowledgeInitialisations();
    Audit::acknowledgeHistoricalGap($organisationId, 1, 'Reviewed', gapReviewer());
    $purge = RetentionPurgeService::fromConfig(config())->purge(365);
    $added = chainRow($organisationId, minutesAgo: 10, attributes: ['log_name' => 'general']);
    // The acknowledgement entry seals in order with the rows after it.
    $this->travel(10)->minutes();
    sealChains();

    expect([$purge->generalRows, $purge->failedChains])->toBe([3, []])
        ->and(DB::table('activity_log')->where('id', $added)->value('chain_position'))->not->toBeNull()
        ->and(verifyReport())->toMatchArray(['exit' => 0, 'breaks' => [], 'reviews' => []]);
})->with(['instance' => null, 'organisation' => ORGANISATION_A]);

it('skips a chain with an unacknowledged historical gap during the retention purge', function (): void {
    $old = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 800, attributes: ['log_name' => 'general']);
    $first = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 40, attributes: ['log_name' => 'general']);
    chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 39, attributes: ['log_name' => 'general']);
    $otherOld = chainRow(ORGANISATION_B, minutesAgo: 60 * 24 * 800, attributes: ['log_name' => 'general']);
    chainRow(ORGANISATION_B, attributes: ['log_name' => 'general']);
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $first)->delete();
    $migration->up();
    acknowledgeInitialisations();

    $purge = RetentionPurgeService::fromConfig(config())->purge(365);

    expect($purge->failedChains)->toBe([ORGANISATION_A])
        ->and(DB::table('activity_log')->where('id', $old)->exists())->toBeTrue()
        ->and(DB::table('activity_log')->where('id', $otherOld)->exists())->toBeFalse();

    acknowledgeInitialisations();
    Audit::acknowledgeHistoricalGap(ORGANISATION_A, 2, 'Reviewed', gapReviewer());
    RetentionPurgeService::fromConfig(config())->purge(365);

    expect(DB::table('activity_log')->where('id', $old)->exists())->toBeFalse()
        ->and(verifyChains()['exit'])->toBe(0);
});

it('requires a reason and a stored reviewer to acknowledge a historical break', function (string $reason, bool $isStored): void {
    $rows = [chainRow(null, minutesAgo: 20), chainRow(null)];
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->where('id', $rows[0])->update(['event' => 'changed']);
    $migration->up();
    $reviewer = $isStored ? gapReviewer() : (new AuthenticatableRecord(['name' => 'Unsaved']))->forceFill(['id' => 4242]);

    expect(fn () => Audit::acknowledgeHistoricalBreak(null, 1, $reason, $reviewer))
        ->toThrow(InvalidArgumentException::class, 'Acknowledging a historical break requires a reason and a stored reviewer.')
        ->and(DB::table('audit_chain_evidence')->where('kind', 'historical-break')->count())->toBe(1)
        ->and(DB::table('activity_log')->where('event', ActivityChainService::BREAK_REVIEW_EVENT)->exists())->toBeFalse();
})->with(['blank reason' => [' ', true], 'unsaved reviewer' => ['Reviewed', false]]);

it('records the reviewer and reason of a historical break acknowledgement in the chain', function (): void {
    $rows = [chainRow(ORGANISATION_A, minutesAgo: 20), chainRow(ORGANISATION_A)];
    sealChains();
    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    DB::table('activity_log')->whereIn('id', $rows)->update(['event' => 'changed']);
    $migration->up();
    acknowledgeInitialisations();
    $reviewer = gapReviewer();

    Audit::acknowledgeHistoricalBreak(ORGANISATION_A, 1, 'Matches the archived row.', $reviewer);
    $entry = DB::table('activity_log')->where('event', ActivityChainService::BREAK_REVIEW_EVENT)->sole();
    $properties = json_decode($entry->properties, true);

    expect($entry)->toMatchObject(['log_name' => 'audit', 'chain_key' => ORGANISATION_A, 'organisation_id' => ORGANISATION_A, 'causer_type' => $reviewer->getMorphClass()])
        ->and((string) $entry->causer_id)->toBe((string) $reviewer->getKey())
        ->and($properties)->toEqual(['organisation_id' => ORGANISATION_A, 'position' => 1, 'reason' => 'Matches the archived row.']);

    Audit::acknowledgeHistoricalBreak(ORGANISATION_A, 2, 'Pasted from the old log: Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123', $reviewer);
    $redacted = json_decode((string) DB::table('activity_log')->where('event', ActivityChainService::BREAK_REVIEW_EVENT)->orderByDesc('id')->value('properties'), true);
    expect($redacted['reason'])->toBe(SecretAttributeFloorService::REDACTED);

    $this->travel(ActivityChainService::SEAL_DELAY_MINUTES + 1)->minutes();
    sealChains();
    expect(verifyChains()['exit'])->toBe(0);
});

it('validates acknowledgement scope and excludes the reserved checkpoint position', function (?string $organisationId, int $position): void {
    expect(fn () => Audit::acknowledgeHistoricalGap($organisationId, $position, 'Reviewed', gapReviewer()))->toThrow(InvalidArgumentException::class)
        ->and(fn () => Audit::acknowledgeHistoricalBreak($organisationId, $position, 'Reviewed', gapReviewer()))->toThrow(InvalidArgumentException::class);
})->with([
    'reserved position' => [ORGANISATION_A, 0],
    'invalid organisation' => ['invalid', 1],
]);

it('authenticates legal holds placed after sealing and permits pruning after expiration', function (): void {
    $held = chainRow(null, minutesAgo: 60 * 24 * 800);
    $publicId = (string) DB::table('activity_log')->where('id', $held)->value('public_id');
    sealChains();

    Audit::placeLegalHold([$publicId], now('UTC')->addDays(2));
    Audit::placeLegalHold([$publicId], now('UTC')->addDay());

    $purger = RetentionPurgeService::fromConfig(config());
    $this->travel(1)->days();
    expect($purger->purge(0)->securityRows)->toBe(0)
        ->and(verifyChains()['exit'])->toBe(0);

    $this->travel(2)->days();
    expect($purger->purge(0)->securityRows)->toBe(1)
        ->and(verifyChains()['exit'])->toBe(0);
});

it('binds a post-seal legal hold to the chain checkpoint', function (): void {
    $id = chainRow(null, minutesAgo: 60 * 24 * 800);
    sealChains();
    $row = DB::table('activity_log')->where('id', $id);
    $original = $row->first(['public_id', 'retain_until', 'retention_digest']);
    Audit::placeLegalHold([(string) $original->public_id], now('UTC')->addDays(2));
    $row->update(['retain_until' => $original->retain_until, 'retention_digest' => $original->retention_digest]);

    expect(verifyChains()['exit'])->toBe(1)
        ->and(RetentionPurgeService::fromConfig(config())->purge(0)->failedChains)->toBe(['instance'])
        ->and($row->exists())->toBeTrue();
});

it('validates hold inputs and keeps a batch atomic when a target is missing', function (): void {
    $id = chainRow(null);
    $publicId = (string) DB::table('activity_log')->where('id', $id)->value('public_id');
    $until = now('UTC')->addDay();

    expect(fn () => Audit::placeLegalHold([], $until))->toThrow(InvalidArgumentException::class)
        ->and(fn () => Audit::placeLegalHold(['bad'], $until))->toThrow(InvalidArgumentException::class)
        ->and(fn () => Audit::placeLegalHold([$publicId], now('UTC')->subDay()))->toThrow(InvalidArgumentException::class)
        ->and(fn () => Audit::placeLegalHold([$publicId, (string) Str::uuid7()], $until))->toThrow(RuntimeException::class)
        ->and(DB::table('activity_log')->where('id', $id)->value('retain_until'))->toBeNull();

    expect(sealChains())->toBe(1);
    Audit::placeLegalHold([strtoupper($publicId), $publicId], $until);
    expect(verifyChains()['exit'])->toBe(0);
});

it('requires sealed rows before placing any hold in a batch', function (): void {
    $sealed = chainRow(null);
    sealChains();
    $unsealed = chainRow(null, minutesAgo: 1);
    $rows = DB::table('activity_log')->whereIn('id', [$sealed, $unsealed])->orderBy('id');
    $publicIds = (clone $rows)->pluck('public_id')->all();

    expect(fn () => Audit::placeLegalHold($publicIds, now('UTC')->addDay()))->toThrow(RuntimeException::class, 'sealed before placing a legal hold')
        ->and((clone $rows)->whereNotNull('retain_until')->exists())->toBeFalse();
});

it('rejects a legal hold when a seal has a position and no content hash', function (): void {
    $id = chainRow(null);
    sealChains();
    $row = DB::table('activity_log')->where('id', $id);
    $row->update(['content_hash' => null]);

    expect(fn () => Audit::placeLegalHold([$row->value('public_id')], now('UTC')->addDay()))
        ->toThrow(RuntimeException::class, 'sealed before placing a legal hold');
});

it('keeps every link verifiable after erasure, and records the erasure in the instance chain', function (): void {
    $person = AuthenticatableRecord::query()->create(['name' => 'Ada Lovelace']);
    $personal = chainRow(ORGANISATION_A, attributes: ['causer_type' => $person->getMorphClass(), 'causer_id' => (string) $person->getKey()]);
    $held = chainRow(ORGANISATION_A, attributes: ['causer_type' => $person->getMorphClass(), 'causer_id' => (string) $person->getKey(), 'retain_until' => '2027-01-01 00:00:00']);
    chainRow(ORGANISATION_A);
    sealChains();

    app(AuditEraser::class)->erase((string) $person->getKey(), (string) Str::uuid(), AuditEraser::ANONYMISE, identifiers: ['Ada Lovelace']);

    $erasureRecord = DB::table('activity_log')->where('log_name', 'audit')->where('event', 'anonymised')->sole();

    expect(DB::table('activity_log')->where('id', $personal)->first(['description', 'personal_salt']))
        ->toEqual((object) ['description' => 'erased signed in', 'personal_salt' => null])
        ->and(DB::table('activity_log')->where('id', $held)->value('personal_salt'))->not->toBeNull()
        ->and(json_decode((string) $erasureRecord->properties, true)['anonymised_rows'][0][0])
        ->toBe(DB::table('activity_log')->where('id', $personal)->value('public_id'))
        ->and($erasureRecord->chain_key)->toBeNull()
        ->and((string) $erasureRecord->retain_until)->toStartWith('2028-11-30')
        ->and(verifyChains())->toMatchArray(['exit' => 0]);

    $this->travel(10)->minutes();
    sealChains();

    expect(DB::table('activity_log')->where('id', $erasureRecord->id)->value('content_hash'))->not->toBeNull()
        ->and(verifyChains()['output'])->toContain('Verified 4 rows; 0 gaps');
});

it('verifies a row erased before it was sealed like any other', function (): void {
    $person = AuthenticatableRecord::query()->create(['name' => 'Ada Lovelace']);
    chainRow(null, attributes: ['causer_type' => $person->getMorphClass(), 'causer_id' => (string) $person->getKey()]);

    app(AuditAnonymiserContract::class)->anonymise(new ErasureSubjectData([MorphReferenceData::of($person)], 'erased', ['Ada Lovelace']));
    sealChains();

    expect(verifyChains())->toMatchArray(['exit' => 0]);
});

it('stops verifying a chain at the first break even if later rows could bridge a retention gap', function (): void {
    $oldest = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 366);
    chainRow(ORGANISATION_A);
    expect(sealChains())->toBe(2);
    DB::table('activity_log')->where('id', $oldest)->update(['description' => 'rewritten']);

    expect(Artisan::call('audit:verify', ['--json' => true]))->toBe(1)
        ->and(json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR))->toMatchArray(['verified' => 0, 'gaps' => 0]);
});

it('detects changes to the evidence retained on erased rows', function (string $column, string $replacement): void {
    $person = AuthenticatableRecord::query()->create(['name' => 'Ada Lovelace']);
    $rowId = chainRow(ORGANISATION_A, attributes: [
        'causer_type' => $person->getMorphClass(), 'causer_id' => (string) $person->getKey(),
        'subject_type' => $person->getMorphClass(), 'subject_id' => '990000',
        'attribute_changes' => '{"old":{"name":"Bob"}}',
    ]);
    sealChains();
    app(AuditEraser::class)->erase((string) $person->getKey(), (string) Str::uuid7(), AuditEraser::ANONYMISE, identifiers: ['Ada Lovelace']);
    expect(verifyChains()['exit'])->toBe(0);

    $this->travel(6)->minutes();
    sealChains();
    DB::table('activity_log')->where('id', $rowId)->update([$column => $replacement]);

    $result = verifyChains();
    expect($result['exit'])->toBe(1)
        ->and($result['output'])->toContain('chain '.ORGANISATION_A.':', 'retained evidence changed after erasure');
})->with([
    'description' => ['description', 'rewritten'],
    'causer' => ['causer_id', '123456'],
    'other subject' => ['subject_id', '123456'],
    'other subject changes' => ['attribute_changes', '{"old":{"name":"Charlie"}}'],
    'principal' => ['owner_principal_public_id', '0193a3b0-7c1d-7000-8000-000000000001'],
]);

it('verifies the latest erasure proof when two people erase data on the same row', function (): void {
    $causer = AuthenticatableRecord::query()->create(['name' => 'Ada Lovelace']);
    $subject = AuthenticatableRecord::query()->create(['name' => 'Bob Example']);
    $rowId = chainRow(ORGANISATION_A, attributes: [
        'causer_type' => $causer->getMorphClass(), 'causer_id' => (string) $causer->getKey(),
        'subject_type' => $subject->getMorphClass(), 'subject_id' => (string) $subject->getKey(),
        'attribute_changes' => '{"old":{"name":"Bob Example"}}',
    ]);
    sealChains();
    $eraser = app(AuditEraser::class);
    $eraser->erase((string) $causer->getKey(), (string) Str::uuid7(), AuditEraser::ANONYMISE, identifiers: ['Ada Lovelace']);
    $row = DB::table('activity_log')->where('id', $rowId);
    $beforeSecondErasure = (clone $row)->value('attribute_changes');

    $eraser->erase((string) $subject->getKey(), (string) Str::uuid7(), AuditEraser::ANONYMISE, identifiers: ['Bob Example']);

    expect(DB::table('activity_log')->where('is_erasure_record', true)->count())->toBe(2)
        ->and(verifyChains()['exit'])->toBe(0);

    $row->update(['attribute_changes' => $beforeSecondErasure]);
    expect(verifyChains()['output'])->toContain('retained evidence changed after erasure');

    $proofs = DB::table('activity_log')->where('is_erasure_record', true);
    $olderProofId = (clone $proofs)->min('id');
    $afterNewerProof = (int) (clone $proofs)->max('id') + 1;
    $proofs->where('id', $olderProofId)->update(['id' => $afterNewerProof]);

    $result = verifyChains();
    expect($result['exit'])->toBe(1)
        ->and($result['output'])->toContain('unauthenticated audit erasure record', 'retained evidence changed after erasure');
});

it('seals healthy chains and names each chain whose head failed verification', function (): void {
    $head = chainRow(ORGANISATION_A);
    $otherHead = chainRow(null);
    expect(sealChains())->toBe(2);
    DB::table('activity_log')->where('id', $head)->update(['content_hash' => 'invalid']);
    DB::table('activity_log')->where('id', $otherHead)->update(['content_hash' => null]);
    $blocked = [chainRow(ORGANISATION_A), chainRow(null)];
    $healthy = chainRow(ORGANISATION_B);

    $result = Artisan::call('audit:seal');
    expect($result)->toBe(1)
        ->and(Artisan::output())->toContain('Sealed 1 rows.', 'chain '.ORGANISATION_A, 'chain instance')
        ->and(DB::table('activity_log')->where('id', $healthy)->value('content_hash'))->not->toBeNull()
        ->and(DB::table('activity_log')->whereIn('id', $blocked)->whereNotNull('chain_position')->exists())->toBeFalse();
});

it('warns about unsealed rows older than the seal interval without failing', function (): void {
    chainRow(ORGANISATION_A, minutesAgo: 70);
    chainRow(ORGANISATION_B, minutesAgo: 66);
    chainRow(ORGANISATION_B, minutesAgo: 65);

    $result = verifyChains();

    expect($result['exit'])->toBe(0)
        ->and($result['output'])->toContain('chain '.ORGANISATION_B.': 1 unsealed rows older than 65 minutes')
        ->and($result['output'])->toContain('chain '.ORGANISATION_A.': 1 unsealed rows older than 65 minutes')
        ->and(Artisan::call('audit:verify', ['--json' => true]))->toBe(0)
        ->and(Artisan::output())->toContain('"breaks":{}');
});

it('stops a chain without forking it when another seal links the rows first', function (): void {
    $first = chainRow(ORGANISATION_A);
    $second = chainRow(ORGANISATION_A);
    $hasInterleaved = false;

    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasInterleaved, $first): void {
        // The unlocked candidate read selects (id, created_at); quoting differs per engine.
        if ($hasInterleaved || preg_match('/created_at\W{0,2} from/', $query->sql) !== 1) {
            return;
        }

        // The other seal links only the first row: sealing the second from the old head would fork the chain.
        $hasInterleaved = true;
        DB::table('activity_log')->where('id', $first)->update(['content_hash' => 'sha256:v1:'.str_repeat('a', 64)]);
    });

    expect(sealChains())->toBe(0)
        ->and(DB::table('activity_log')->where('id', $first)->value('content_hash'))->toBe('sha256:v1:'.str_repeat('a', 64))
        ->and(DB::table('activity_log')->where('id', $second)->value('content_hash'))->toBeNull();
});

it('seals a chain longer than one chunk in one run', function (): void {
    chainRow(ORGANISATION_A);
    ActivityChainService::recordErasure(DB::connection(), 'activity_log', config(), [(string) Str::uuid7()]);
    $firstProofId = DB::table('activity_log')->where('is_erasure_record', true)->value('public_id');

    foreach (range(1, 498) as $rowNumber) {
        chainRow(ORGANISATION_A);
    }

    ActivityChainService::recordErasure(DB::connection(), 'activity_log', config(), [(string) Str::uuid7()]);
    chainRow(ORGANISATION_A);
    chainRow(ORGANISATION_A);
    DB::table('activity_log')->where('is_erasure_record', true)->update([
        'personal_digest' => null,
        'chain_key' => ORGANISATION_A,
        'created_at' => now('UTC')->subMinutes(10),
    ]);

    $logger = Log::spy();
    expect(sealChains())->toBe(501)
        ->and(DB::table('activity_log')->whereNull('content_hash')->pluck('is_erasure_record')->map(fn (mixed $flag): bool => (bool) $flag)->all())->toBe([true, true])
        ->and(verifyChains()['output'])->toContain(
            'Verified 501 rows; 0 gaps',
            'chain '.ORGANISATION_A.": row {$firstProofId}: unauthenticated audit erasure record",
        );
    $logger->shouldHaveReceived('warning')->once()->with('Audit seal skipped unauthenticated erasure records.', ['skipped_rows' => 2]);
});

/** One payload line as docs/reference-schema.md specifies it: `name=N` or `name=S<bytes>:<value>`. */
function expectedPayloadLine(string $column, ?string $value): string
{
    return $column.'='.($value === null ? 'N' : 'S'.strlen($value).':'.$value);
}

/** @param list<string> $columns */
function expectedEvidencePayload(stdClass $row, array $columns): string
{
    return implode("\n", array_map(fn (string $column): string => expectedPayloadLine(
        $column,
        $column === 'is_erasure_record' ? ((bool) $row->{$column} ? '1' : '0') : ($row->{$column} === null ? null : (string) $row->{$column}),
    ), $columns));
}

it('signs the retention and checkpoint fields in the canonical order', function (): void {
    config()->set('audit.chain.keyed', false);
    $id = chainRow(ORGANISATION_A);
    sealChains();
    $row = DB::table('activity_log')->where('id', $id);
    Audit::placeLegalHold([$row->value('public_id')], now('UTC')->addDay());

    $held = $row->sole();
    $checkpoint = DB::table('audit_chain_evidence')->where('chain_partition', ORGANISATION_A)->where('first_position', 0)->sole();
    $start = DB::table('audit_chain_evidence')->where('chain_partition', ORGANISATION_A)->where('kind', 'chain-start')->sole();
    $startRecord = expectedEvidencePayload($start, CHAIN_EVIDENCE_PAYLOAD_FIELDS)."\n".expectedPayloadLine('digest', $start->digest);
    $retention = expectedEvidencePayload($held, ['id', 'public_id', 'chain_key', 'chain_position', 'content_hash', 'log_name', 'created_at', 'is_erasure_record', 'retain_until']);
    $hold = expectedEvidencePayload($held, ['id', 'public_id', 'retain_until', 'retention_digest']);
    $evidence = expectedEvidencePayload($checkpoint, CHAIN_EVIDENCE_PAYLOAD_FIELDS);

    expect($held->retention_digest)->toBe('sha256:v1:'.hash('sha256', "audit-retention:v1\n{$retention}"))
        ->and($checkpoint->holds_digest)->toBe('sha256:v1:'.hash('sha256', "audit-holds:v1\n{$hold}\naudit-chain-evidence:v1\n{$startRecord}\n"))
        ->and($checkpoint->digest)->toBe('sha256:v1:'.hash('sha256', "audit-chain-evidence:v1\n{$evidence}"));
});

it('requires a retention receipt to start at the expected predecessor', function (): void {
    config()->set('audit.chain.keyed', false);
    chainRow(null, minutesAgo: 60 * 24 * 700);
    chainRow(null, minutesAgo: 60 * 24 * 800);
    chainRow(null);
    sealChains();
    acknowledgeInitialisations();
    expect(Audit::prune()->securityRows)->toBe(1);

    $receiptQuery = DB::table('audit_chain_evidence')->where('first_position', 2);
    $receipt = (clone $receiptQuery)->sole();
    $receipt->previous_hash = 'unexpected predecessor';
    $payload = expectedEvidencePayload($receipt, CHAIN_EVIDENCE_PAYLOAD_FIELDS);
    $receiptQuery->update(['previous_hash' => $receipt->previous_hash, 'digest' => 'sha256:v1:'.hash('sha256', "audit-chain-evidence:v1\n{$payload}")]);

    expect(verifyChains()['output'])->toContain('previous_hash does not link to row');
});

it('hashes the documented payload, so another release or tool can recompute every link', function (): void {
    config()->set('audit.chain.keyed', false);
    $rowValues = fn (string $publicId, string $description): array => [
        'public_id' => $publicId, 'log_name' => 'auth', 'event' => 'signed-in', 'subject_type' => 'user',
        'causer_type' => 'user', 'organisation_id' => ORGANISATION_A, 'schema_version' => 3, 'chain_key' => ORGANISATION_A,
        'batch_uuid' => '0193a3b0-7c1d-7000-8000-00000000babe', 'created_at' => '2026-12-01 11:50:00',
        'description' => $description, 'subject_id' => '42', 'causer_id' => '43',
        'actor_principal_public_id' => '0193a3b0-7c1d-7000-8000-00000000a6e7',
        'owner_principal_public_id' => '0193a3b0-7c1d-7000-8000-00000000013e',
        'attribute_changes' => '{"attributes":{"name":"Ada"}}', 'properties' => '{"ip":"192.0.2.1"}',
        'request_id' => 'request-1', 'trace_id' => str_repeat('f', 32),
    ];
    $rowsToSeal = [
        $rowValues('0193a3b0-7c1d-7000-8000-000000000001', 'Ada Lovelace signed in'),
        $rowValues('0193a3b0-7c1d-7000-8000-000000000002', 'Ada Lovelace signed out'),
    ];
    DB::table('activity_log')->insert($rowsToSeal);

    sealChains();

    $sealedRows = DB::table('activity_log')->orderBy('id')->get()->all();
    $previousHash = null;

    foreach ($rowsToSeal as $position => $values) {
        $sealedRow = $sealedRows[$position];
        $personalPayload = $sealedRow->personal_salt."\n".implode("\n", array_map(
            // As stored: MySQL rewrites JSON with its own spacing, and the seal hashes what the row holds.
            fn (string $column): string => expectedPayloadLine($column, $sealedRow->{$column} === null ? null : (string) $sealedRow->{$column}),
            ['description', 'subject_id', 'causer_id', 'actor_principal_public_id', 'owner_principal_public_id', 'subject_morph_uuid', 'causer_morph_uuid', 'api_key_id', 'api_key_created_by', 'attribute_changes', 'properties', 'request_id', 'trace_id'],
        ));
        $contentPayload = ($previousHash ?? '')."\n".implode("\n", [
            ...array_map(
                fn (string $column): string => expectedPayloadLine($column, (string) $values[$column]),
                ['public_id', 'log_name', 'event', 'subject_type', 'causer_type', 'organisation_id', 'schema_version', 'chain_key'],
            ),
            expectedPayloadLine('chain_position', (string) ($position + 1)),
            expectedPayloadLine('previous_created_at', $rowsToSeal[$position - 1]['created_at'] ?? null),
            expectedPayloadLine('batch_uuid', $values['batch_uuid']),
            expectedPayloadLine('created_at', $values['created_at']),
            expectedPayloadLine('is_erasure_record', '0'),
            expectedPayloadLine('personal_digest', $sealedRow->personal_digest),
        ]);

        expect($sealedRow->personal_digest)->toBe('sha256:v1:'.hash('sha256', $personalPayload))
            ->and($sealedRow->previous_hash)->toBe($previousHash)
            ->and($sealedRow->content_hash)->toBe('sha256:v1:'.hash('sha256', $contentPayload));

        $previousHash = $sealedRow->content_hash;
    }
});

it('writes the erasure record as a current, held row of the instance chain', function (): void {
    $key = str_repeat('r', 32);
    config()->set('audit.chain.key', $key);
    $target = chainRow(null, 'Scrubbed text', attributes: ['properties' => '{"email":"erased","name":"erased"}']);
    $row = DB::table('activity_log')->where('id', $target)->sole();
    $insertStatement = null;
    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$insertStatement): void {
        if (str_starts_with($query->sql, 'insert')) {
            $insertStatement = $query->sql;
        }
    });

    ActivityChainService::recordErasure(DB::connection(), 'activity_log', config(), [$row->public_id]);

    $record = DB::table('activity_log')->where('is_erasure_record', true)->sole();

    $personalFields = [
        'description' => 'Activity rows anonymised',
        'subject_id' => null, 'causer_id' => null, 'actor_principal_public_id' => null, 'owner_principal_public_id' => null,
        'subject_morph_uuid' => null, 'causer_morph_uuid' => null, 'api_key_id' => null, 'api_key_created_by' => null,
        'attribute_changes' => null,
        'properties' => null,
        'request_id' => null, 'trace_id' => null,
    ];
    $retainedFields = array_replace(['public_id' => $row->public_id, ...$personalFields], array_intersect_key((array) $row, $personalFields));
    $retainedPayload = implode("\n", ['erased-row:v1', ...array_map(expectedPayloadLine(...), array_keys($retainedFields), array_values($retainedFields))]);
    $expectedDigest = 'hmac-sha256:v1:'.hash('sha256', $key).':'.hash_hmac('sha256', $retainedPayload, $key);
    $expectedEvidence = ['anonymised_rows' => [[$row->public_id, $expectedDigest]]];
    $personalFields['properties'] = json_encode($expectedEvidence, JSON_THROW_ON_ERROR);
    $payload = implode("\n", [
        'erasure-record:v1', $record->public_id, $record->personal_salt,
        expectedPayloadLine('id', (string) $record->id),
        ...array_map(expectedPayloadLine(...), array_keys($personalFields), array_values($personalFields)),
    ]);
    expect($record->personal_salt)->toHaveLength(32)
        ->and(json_decode($record->properties, true, flags: JSON_THROW_ON_ERROR))->toBe($expectedEvidence)
        ->and($record->personal_digest)->toBe('hmac-sha256:v1:'.hash('sha256', $key).':'.hash_hmac('sha256', $payload, $key))
        ->and($record->schema_version)->toEqual(Activity::currentSchemaVersion())
        ->and($record->updated_at)->toBe(Activity::newConfiguredModel()->fromDateTime(now('UTC')))
        ->and($record->chain_key)->toBeNull()
        ->and(Str::isUuid($record->public_id))->toBeTrue()
        // The row states its format itself: the frozen column default would not follow a format bump.
        ->and($insertStatement)->toContain('schema_version');
});

it('fails closed on a malformed authenticated erasure record', function (mixed $entries): void {
    $key = str_repeat('r', 32);
    config()->set('audit.chain.key', $key);
    ActivityChainService::recordErasure(DB::connection(), 'activity_log', config(), [(string) Str::uuid7()]);
    $record = DB::table('activity_log')->sole();
    $properties = json_encode(['anonymised_rows' => $entries], JSON_THROW_ON_ERROR);
    $fields = [
        'id' => (string) $record->id, 'description' => (string) $record->description,
        'subject_id' => null, 'causer_id' => null, 'actor_principal_public_id' => null, 'owner_principal_public_id' => null,
        'subject_morph_uuid' => null, 'causer_morph_uuid' => null, 'api_key_id' => null, 'api_key_created_by' => null,
        'attribute_changes' => null, 'properties' => $properties, 'request_id' => null, 'trace_id' => null,
    ];
    $payload = implode("\n", [
        'erasure-record:v1', $record->public_id, $record->personal_salt,
        ...array_map(expectedPayloadLine(...), array_keys($fields), array_values($fields)),
    ]);
    DB::table('activity_log')->where('id', $record->id)->update([
        'properties' => $properties,
        'personal_digest' => 'hmac-sha256:v1:'.hash('sha256', $key).':'.hash_hmac('sha256', $payload, $key),
    ]);

    $result = verifyChains();
    expect($result['exit'])->toBe(1)
        ->and($result['output'])->toContain('malformed audit erasure record');
})->with([
    'scalar instead of a list' => ['invalid'],
    'object instead of a list' => [['named' => ['row', 'digest']]],
    'scalar instead of a pair' => [['invalid']],
    'object instead of a pair' => [[['first' => 'row', 'second' => 'digest']]],
    'short pair' => [[['row']]],
    'long pair' => [[['row', 'digest', 'extra']]],
    'non-string UUID' => [[[123, 'digest']]],
    'non-string digest' => [[['row', 123]]],
]);

it('schedules the seal hourly on one server unless the product turns it off', function (bool $isScheduled): void {
    config()->set('audit.chain.schedule', $isScheduled);
    $this->app->forgetInstance(Schedule::class);

    $sealEvents = collect(app(Schedule::class)->events())
        ->filter(fn ($event): bool => str_contains((string) $event->command, 'audit:seal'))
        ->values();

    expect($sealEvents)->toHaveCount($isScheduled ? 1 : 0);

    if ($isScheduled) {
        expect($sealEvents[0]->expression)->toBe('0 * * * *')
            ->and($sealEvents[0]->onOneServer)->toBeTrue()
            ->and($sealEvents[0]->withoutOverlapping)->toBeTrue();
    }
})->with([true, false]);

/** A product anonymiser that knows nothing about holds or the chain: it scrubs every row in scope. */
function bindCarelessAnonymiser(string $description = 'scrubbed'): void
{
    app()->instance(AuditAnonymiserContract::class, new class($description) implements AuditAnonymiserContract
    {
        public function __construct(private readonly string $description) {}

        public function anonymise(ErasureSubjectData $subject): AnonymisationReportData
        {
            return new AnonymisationReportData(0);
        }

        public function anonymiseForErasure(Activity $activityModel, ErasureSubjectData $subject, array $publicIds, ?string $organisationId, string $mode, bool $isDryRun): ErasureReport
        {
            if (! $isDryRun) {
                DB::table('activity_log')->where('is_erasure_record', false)
                    ->update(['description' => $this->description, 'anonymised_at' => now('UTC')]);
            }

            return new ErasureReport('qiick/laravel-audit', $mode, $isDryRun, []);
        }

        public function ownedRowsForExport(Activity $activityModel, ErasureSubjectData $subject, array $publicIds, ?string $organisationId): array
        {
            return [];
        }
    });
    app()->forgetInstance(AuditEraser::class);
}

it('rolls back a product anonymiser that changes a row under legal hold', function (): void {
    $held = chainRow(ORGANISATION_A, attributes: ['retain_until' => '2027-01-01 00:00:00']);
    $free = chainRow(ORGANISATION_A);
    bindCarelessAnonymiser();

    expect(fn () => app(AuditEraser::class)->erase('420000', (string) Str::uuid(), AuditEraser::ANONYMISE))
        ->toThrow(LogicException::class, 'The audit anonymiser changed or deleted a row under legal hold: the erasure was rolled back.')
        ->and(DB::table('activity_log')->whereIn('id', [$held, $free])->pluck('description')->unique()->all())->toBe(['ada@example.test signed in']);
});

it('deletes the salt and records the erasure of rows a product anonymiser scrubbed', function (): void {
    chainRow(ORGANISATION_A);
    chainRow(null);
    sealChains();
    bindCarelessAnonymiser();

    app(AuditEraser::class)->erase('420000', (string) Str::uuid(), AuditEraser::ANONYMISE);

    expect(DB::table('activity_log')->where('description', 'scrubbed')->whereNotNull('personal_salt')->exists())->toBeFalse()
        ->and(DB::table('activity_log')->where('log_name', 'audit')->where('event', 'anonymised')->count())->toBe(1)
        ->and(verifyChains())->toMatchArray(['exit' => 0]);
});

it('records a fresh proof when a product anonymiser scrubs an already erased row', function (): void {
    $rowId = chainRow(ORGANISATION_A);
    sealChains();
    bindCarelessAnonymiser();
    app(AuditEraser::class)->erase('420000', (string) Str::uuid7(), AuditEraser::ANONYMISE);

    $this->travel(6)->minutes();
    sealChains();
    bindCarelessAnonymiser('scrubbed again');
    app(AuditEraser::class)->erase('420001', (string) Str::uuid7(), AuditEraser::ANONYMISE);

    $row = DB::table('activity_log')->where('id', $rowId)->sole();
    expect($row->description)->toBe('scrubbed again')
        ->and($row->personal_salt)->toBeNull()
        ->and(DB::table('activity_log')->where('is_erasure_record', true)->count())->toBe(2)
        ->and(verifyChains()['exit'])->toBe(0);
});

it('seals a late commit after the existing head and verifies the chain in seal order (P3)', function (): void {
    $headId = chainRow(ORGANISATION_A, minutesAgo: 120, attributes: ['id' => 5]);
    expect(sealChains())->toBe(1);

    $lateId = chainRow(ORGANISATION_A, minutesAgo: 180, attributes: ['id' => 3]);
    expect(verifyChains()['output'])->toContain('1 unsealed rows older than 65 minutes')
        ->and(sealChains())->toBe(1)
        ->and(sealChains())->toBe(0);

    $rows = DB::table('activity_log')->get()->keyBy('id');
    expect((int) $rows[$headId]->chain_position)->toBe(1)
        ->and((int) $rows[$lateId]->chain_position)->toBe(2)
        ->and($rows[$lateId]->previous_hash)->toBe($rows[$headId]->content_hash)
        ->and(verifyChains()['output'])->toContain('Verified 2 rows; 0 gaps')
        ->not->toContain('unsealed');
});

it('uses the server clock for sealing and pruning despite application-supplied dates (P4 and P4b)', function (): void {
    activity('auth')->log('first');
    activity('auth')->createdAt(now('UTC')->addYears(5))->log('second');
    activity('auth')->tap(function (Activity $activity): void {
        $activity->created_at = now('UTC')->subYears(3);
    })->log('third');

    $this->travel(3)->hours();
    expect(sealChains())->toBe(3);
    $this->artisan('audit:prune')->assertSuccessful();

    expect(DB::table('activity_log')->count())->toBe(3)
        ->and(verifyChains()['output'])->toContain('Verified 3 rows; 0 gaps');
});

it('reserves erasure evidence properties for the chain recorder', function (): void {
    activity('audit')->event('anonymised')->causedByAnonymous()
        ->withProperties([
            'anonymised_public_ids' => [(string) Str::uuid7()],
            'anonymised_rows' => [[(string) Str::uuid7(), 'forged']],
            'erasure_organisation_id' => ORGANISATION_A,
        ])
        ->log('ordinary activity');

    expect(Activity::query()->sole()->properties->all())->toBe(['actor_kind' => 'unattended']);
});

it('keeps erasure evidence for a surviving row after its original retention window (P8)', function (): void {
    $person = AuthenticatableRecord::query()->create(['name' => 'Ada Lovelace']);
    $erased = chainRow(ORGANISATION_A, attributes: ['causer_type' => $person->getMorphClass(), 'causer_id' => (string) $person->getKey()]);
    expect(sealChains())->toBe(1);
    app(AuditEraser::class)->erase((string) $person->getKey(), (string) Str::uuid7(), AuditEraser::ANONYMISE);
    Audit::placeLegalHold([(string) DB::table('activity_log')->where('id', $erased)->value('public_id')], now('UTC')->addDays(900));
    $this->travel(740)->days();

    expect(RetentionPurgeService::fromConfig(config())->purge(0, isDryRun: true))->toEqual(new RetentionPurgeResultData(0, 0, false, []))
        ->and(RetentionPurgeService::fromConfig(config())->purge(0))->toEqual(new RetentionPurgeResultData(0, 0, false, []))
        ->and(DB::table('activity_log')->count())->toBe(2)
        ->and(verifyChains()['exit'])->toBe(0);
});

it('reports verification results as structured JSON without changing its exit status', function (): void {
    chainRow(ORGANISATION_A, minutesAgo: 66);
    chainRow(ORGANISATION_B, minutesAgo: 66);
    expect(sealChains())->toBe(2);
    chainRow(null, minutesAgo: 66);
    DB::table('activity_log')->where('chain_key', ORGANISATION_B)->update(['description' => 'changed']);

    expect(Artisan::call('audit:verify', ['--json' => true]))->toBe(1);
    $report = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);

    expect($report)->toHaveKeys(['verified', 'gaps', 'breaks', 'warnings'])
        ->and($report['verified'])->toBe(1)
        ->and($report['gaps'])->toBe(0)
        ->and($report['breaks'][ORGANISATION_B])->toContain('personal data changed')
        ->and($report['warnings'])->toBe(['chain instance: 1 unsealed rows older than 65 minutes']);
});

it('verifies a retention gap when a late commit expires before its seal predecessor', function (): void {
    chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 364);
    expect(sealChains())->toBe(1);
    $lateId = chainRow(ORGANISATION_A, minutesAgo: 60 * 24 * 366, attributes: ['log_name' => 'general']);
    $lastId = chainRow(ORGANISATION_A);
    // An entry dated before the chain's first seal awaits review before the purge may touch the chain.
    expect(sealChains())->toBe(2)
        ->and(verifyReport()['exit'])->toBe(VerifyActivityChainCommand::PENDING_INITIALISATION);
    acknowledgeInitialisations();
    expect(RetentionPurgeService::fromConfig(config())->purge(0))->toEqual(new RetentionPurgeResultData(1, 0, false, []))
        ->and(DB::table('activity_log')->where('id', $lateId)->exists())->toBeFalse()
        ->and(DB::table('activity_log')->where('id', $lastId)->exists())->toBeTrue()
        ->and(verifyChains()['output'])->toContain('Verified 2 rows; 1 gaps');
});

it('accepts a prefix gap after the actual retention prune', function (): void {
    chainRow(null, minutesAgo: 60 * 24 * 366, attributes: ['log_name' => 'general']);
    chainRow(null);
    expect(sealChains())->toBe(2)
        ->and(RetentionPurgeService::fromConfig(config())->purge(0))->toEqual(new RetentionPurgeResultData(1, 0, false, []))
        ->and(verifyChains()['output'])->toContain('Verified 1 rows; 1 gaps');
});

it('reports an incomplete seal state even if the damaged position is at the head', function (string $column): void {
    $rowId = chainRow(null);
    expect(sealChains())->toBe(1);
    DB::table('activity_log')->where('id', $rowId)->update([$column => null]);

    $publicId = DB::table('activity_log')->where('id', $rowId)->value('public_id');
    $reason = $column === 'chain_position' ? 'incomplete chain position' : 'content_hash does not match the row';
    expect(verifyChains())->toMatchArray(['exit' => 1])
        ->and(verifyChains()['output'])->toContain("row {$publicId}: {$reason}");

    if ($column === 'content_hash') {
        $candidate = chainRow(null);
        expect(sealChains())->toBe(0)
            ->and(DB::table('activity_log')->where('id', $candidate)->value('chain_position'))->toBeNull();
    }
})->with(['chain_position', 'content_hash']);

it('rolls back the entire seal chunk when another writer claims a position', function (): void {
    $first = chainRow(ORGANISATION_A);
    $second = chainRow(ORGANISATION_A);
    $hasInterleaved = false;

    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use (&$hasInterleaved): void {
        if ($hasInterleaved || preg_match('/created_at\W{0,2} from/', $query->sql) !== 1) {
            return;
        }

        // The contender's slot appears after reading candidates. Claiming the
        // second position must roll back the first update in the same chunk.
        $hasInterleaved = true;
        chainRow(ORGANISATION_A, attributes: ['chain_position' => 2]);
    });

    expect(sealChains())->toBe(0)
        ->and($hasInterleaved)->toBeTrue()
        ->and(DB::table('activity_log')->whereIn('id', [$first, $second])->whereNotNull('content_hash')->exists())->toBeFalse();
});

it('reports a discontinuous seal position even when the previous hash still links', function (): void {
    $first = chainRow(null);
    $second = chainRow(null);
    expect(sealChains())->toBe(2);
    $firstPublicId = DB::table('activity_log')->where('id', $first)->value('public_id');
    $secondPublicId = DB::table('activity_log')->where('id', $second)->value('public_id');
    DB::table('activity_log')->where('id', $second)->update(['chain_position' => 3]);

    expect(verifyChains())->toMatchArray(['exit' => 1])
        ->and(verifyChains()['output'])->toContain("row {$secondPublicId}: previous_hash does not link to row {$firstPublicId}");
});

it('bounds retries for database contention without partially sealing rows', function (int $conflicts): void {
    $rowId = chainRow(null);
    $failedAttempts = 0;

    Event::listen(QueryExecuted::class, function (QueryExecuted $query) use ($conflicts, &$failedAttempts): void {
        if ($failedAttempts < $conflicts && preg_match('/created_at\W{0,2} from/', $query->sql) === 1) {
            $failedAttempts++;

            throw new RuntimeException('database is locked');
        }
    });

    if ($conflicts === 2) {
        expect(sealChains())->toBe(1)
            ->and(DB::table('activity_log')->where('id', $rowId)->value('content_hash'))->not->toBeNull();
    } else {
        expect(fn () => sealChains())->toThrow(RuntimeException::class, 'database is locked')
            ->and(DB::table('activity_log')->where('id', $rowId)->value('content_hash'))->toBeNull();
    }

    expect($failedAttempts)->toBe($conflicts);
})->with([2, 3]);

it('seals with HMAC by default and verifies after rotating the application key', function (): void {
    $previousKey = config('app.key');
    $oldRow = chainRow(null);
    expect(sealChains())->toBe(1);
    $oldHash = DB::table('activity_log')->where('id', $oldRow)->value('content_hash');
    expect($oldHash)->toMatch('/^hmac-sha256:v1:[0-9a-f]{64}:[0-9a-f]{64}$/');

    config()->set('app.key', 'base64:'.base64_encode(str_repeat('b', 32)));
    config()->set('app.previous_keys', [$previousKey]);
    $newRow = chainRow(null);
    expect(sealChains())->toBe(1);
    $linked = DB::table('activity_log')->where('id', $newRow)->sole();
    expect($linked->previous_hash)->toBe($oldHash)
        ->and(explode(':', $linked->content_hash)[2])->not->toBe(explode(':', $oldHash)[2])
        ->and(verifyChains()['exit'])->toBe(0);
    $this->artisan('audit:check')->assertSuccessful();

    config()->set('app.previous_keys', []);
    expect(verifyChains()['exit'])->toBe(1);
    $this->artisan('audit:check')->assertFailed();
});

it('allows a blank environment value for previous signing keys and trims entries', function (bool $hasPreviousKey): void {
    $previousKey = 'base64:'.base64_encode(str_repeat('p', 32));
    $configured = $hasPreviousKey ? " , {$previousKey} , " : '';
    $original = getenv('AUDIT_CHAIN_PREVIOUS_KEYS');
    putenv('AUDIT_CHAIN_PREVIOUS_KEYS='.$configured);

    try {
        $config = require __DIR__.'/../../config/audit.php';
    } finally {
        putenv($original === false ? 'AUDIT_CHAIN_PREVIOUS_KEYS' : 'AUDIT_CHAIN_PREVIOUS_KEYS='.$original);
    }

    $previousKeys = $config['chain']['previous_keys'];
    expect($previousKeys)->toBe($hasPreviousKey ? [$previousKey] : []);
    config()->set('audit.chain.key', str_repeat('c', 32));
    config()->set('audit.chain.previous_keys', $previousKeys);
    chainRow(null);
    $this->artisan('audit:check')->assertSuccessful();
    expect(sealChains())->toBe(1);
})->with([false, true]);

it('reads a retirement date for a previous key from the environment', function (): void {
    $previousKey = 'base64:'.base64_encode(str_repeat('p', 32));
    $original = getenv('AUDIT_CHAIN_PREVIOUS_KEYS');
    putenv("AUDIT_CHAIN_PREVIOUS_KEYS={$previousKey}@2026-12-01T12:00:00Z, base64:".base64_encode(str_repeat('q', 32)));

    try {
        $config = require __DIR__.'/../../config/audit.php';
    } finally {
        putenv($original === false ? 'AUDIT_CHAIN_PREVIOUS_KEYS' : 'AUDIT_CHAIN_PREVIOUS_KEYS='.$original);
    }

    expect($config['chain']['previous_keys'])->toBe([
        ['key' => $previousKey, 'valid_until' => '2026-12-01T12:00:00Z'],
        'base64:'.base64_encode(str_repeat('q', 32)),
    ]);
});

it('verifies entries a retired key signed before its valid-until date and rejects later ones', function (): void {
    $oldKey = str_repeat('o', 32);
    config()->set('audit.chain.key', $oldKey);
    chainRow(null, minutesAgo: 60);
    $late = chainRow(null, minutesAgo: 10);
    expect(sealChains())->toBe(2);

    // Retired between the two entries: the later one names a date the old key may no longer sign.
    config()->set('audit.chain.key', str_repeat('n', 32));
    config()->set('audit.chain.previous_keys', [['key' => $oldKey, 'valid_until' => now('UTC')->subMinutes(30)->toIso8601ZuluString()]]);
    $lateId = DB::table('activity_log')->where('id', $late)->value('public_id');

    expect(verifyChains())->toMatchArray(['exit' => 1])
        ->and(verifyChains()['output'])->toContain("row {$lateId}: content_hash does not match the row");

    config()->set('audit.chain.previous_keys', [['key' => $oldKey, 'valid_until' => now('UTC')->toIso8601ZuluString()]]);
    chainRow(null, minutesAgo: 6);
    expect(sealChains())->toBe(1)
        ->and(verifyChains()['exit'])->toBe(0)
        ->and(explode(':', (string) DB::table('activity_log')->orderByDesc('id')->value('content_hash'))[2])->toBe(hash('sha256', str_repeat('n', 32)));
});

it('requires explicit opt-out to verify an unkeyed chain', function (): void {
    config()->set('audit.chain.keyed', false);
    chainRow(null);
    expect(sealChains())->toBe(1)
        ->and(DB::table('activity_log')->value('content_hash'))->toStartWith('sha256:v1:')
        ->and(verifyChains()['exit'])->toBe(0);

    config()->set('audit.chain.keyed', true);
    expect(verifyChains()['exit'])->toBe(1);
    $this->artisan('audit:check')->assertFailed();
    chainRow(null);
    $this->artisan('audit:seal')->expectsOutputToContain('Cannot seal chain instance')->assertFailed();
});

it('requires independently authenticated evidence when a personal salt was removed', function (string $column, ?string $invalidValue): void {
    $person = AuthenticatableRecord::query()->create(['name' => 'Ada Lovelace']);
    chainRow(null, attributes: ['causer_type' => $person->getMorphClass(), 'causer_id' => (string) $person->getKey()]);
    expect(sealChains())->toBe(1);
    app(AuditEraser::class)->erase((string) $person->getKey(), (string) Str::uuid7(), AuditEraser::ANONYMISE);
    expect(verifyChains()['exit'])->toBe(0);
    $proof = DB::table('activity_log')->where('is_erasure_record', true);
    $record = (clone $proof)->sole();
    expect($record->content_hash)->toBeNull()
        ->and($record->personal_digest)->toStartWith('hmac-sha256:v1:');

    $proof->update([$column => $invalidValue]);
    $publicId = $column === 'public_id' ? $invalidValue : $record->public_id;
    $verification = verifyChains();
    expect($verification['exit'])->toBe(1)
        ->and($verification['output'])->toContain("chain instance: row {$publicId}: unauthenticated audit erasure record");
    $this->travel(6)->minutes();
    expect(sealChains())->toBe(0)
        ->and($proof->sole()->content_hash)->toBeNull();
})->with([
    'missing digest' => ['personal_digest', null],
    'changed public ID' => ['public_id', '0193a3b0-7c1d-7000-8000-000000000001'],
    'wrong log' => ['log_name', 'auth'],
    'wrong event' => ['event', 'signed-in'],
    'unexpected causer type' => ['causer_type', 'user'],
]);

it('continues reading authenticated erasure proofs after an unusable one', function (): void {
    // The target of the first proof has already aged out of the audit table.
    ActivityChainService::recordErasure(DB::connection(), 'activity_log', config(), [(string) Str::uuid7()]);
    DB::table('activity_log')->where('is_erasure_record', true)->update(['personal_digest' => null]);

    $person = AuthenticatableRecord::query()->create(['name' => 'Ada Lovelace']);
    $rowId = chainRow(ORGANISATION_A, attributes: ['causer_type' => $person->getMorphClass(), 'causer_id' => (string) $person->getKey()]);
    app(ActivityChainService::class)->seal();
    app(AuditEraser::class)->erase((string) $person->getKey(), (string) Str::uuid7(), AuditEraser::ANONYMISE);

    $verification = verifyChains();
    expect(DB::table('activity_log')->where('id', $rowId)->value('personal_salt'))->toBeNull()
        ->and($verification['exit'])->toBe(1)
        ->and($verification['output'])->toContain('chain instance:', 'Verified 1 rows')
        ->not->toContain('chain '.ORGANISATION_A.':');
});

it('seals the rest of the batch and other chains after finding invalid erasure evidence', function (bool $hasFutureTimestamp): void {
    $before = chainRow(null);
    ActivityChainService::recordErasure(DB::connection(), 'activity_log', config(), [(string) Str::uuid7()]);
    $proof = DB::table('activity_log')->where('is_erasure_record', true);
    $record = (clone $proof)->sole();
    $proof->update(['personal_digest' => null, 'created_at' => $hasFutureTimestamp ? now('UTC')->addDay() : now('UTC')->subMinutes(10)]);
    $after = chainRow(null);
    $other = chainRow(ORGANISATION_A);
    $logger = Log::spy();

    $this->artisan('audit:seal')
        ->expectsOutput('Skipped 1 unauthenticated audit erasure record(s). Run audit:verify for findings.')
        ->expectsOutput('Sealed 3 rows.')
        ->assertSuccessful();

    $logger->shouldHaveReceived('warning')->once()->with('Audit seal skipped unauthenticated erasure records.', ['skipped_rows' => 1]);
    $rows = DB::table('activity_log')->get()->keyBy('id');
    expect($rows[$record->id]->content_hash)->toBeNull()
        ->and($rows[$record->id]->chain_position)->toBeNull()
        ->and($rows[$after]->previous_hash)->toBe($rows[$before]->content_hash)
        ->and((int) $rows[$after]->chain_position)->toBe(2)
        ->and($rows[$other]->content_hash)->not->toBeNull()
        ->and(verifyChains())->toMatchArray(['exit' => 1]);

    expect(Artisan::call('audit:verify', ['--json' => true]))->toBe(1)
        ->and(json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR))->toMatchArray([
            'verified' => 3,
            'breaks' => ['instance' => "row {$record->public_id}: unauthenticated audit erasure record"],
        ]);
})->with([false, true]);

it('defers a chain at an authenticated erasure record younger than the seal delay', function (): void {
    ActivityChainService::recordErasure(DB::connection(), 'activity_log', config(), [(string) Str::uuid7()]);
    $laterRow = chainRow(null);
    $logger = Log::spy();

    expect(sealChains())->toBe(0)
        ->and(DB::table('activity_log')->where('id', $laterRow)->value('content_hash'))->toBeNull();
    $logger->shouldNotHaveReceived('warning');

    $this->travel(6)->minutes();
    expect(sealChains())->toBe(2)
        ->and(verifyChains()['exit'])->toBe(0);
});

it('writes and verifies a scoped erasure proof in the organisation chain', function (bool $usesReplacement): void {
    $person = AuthenticatableRecord::query()->create(['name' => 'Ada Lovelace']);
    $rowId = chainRow(ORGANISATION_A, attributes: ['causer_type' => $person->getMorphClass(), 'causer_id' => (string) $person->getKey()]);
    sealChains();

    if ($usesReplacement) {
        bindCarelessAnonymiser();
    }

    app(AuditEraser::class)->erase((string) $person->getKey(), (string) Str::uuid7(), AuditEraser::ANONYMISE, organisationId: ORGANISATION_A);

    $proof = DB::table('activity_log')->where('is_erasure_record', true)->sole();
    expect($proof->organisation_id)->toBe(ORGANISATION_A)
        ->and($proof->chain_key)->toBe(ORGANISATION_A)
        ->and(DB::table('activity_log')->where('id', $rowId)->value('personal_salt'))->toBeNull()
        ->and(verifyChains()['exit'])->toBe(0);

    $this->travel(10)->minutes();
    expect(sealChains())->toBe(1)
        ->and(DB::table('activity_log')->where('id', $proof->id)->value('previous_hash'))
        ->toBe(DB::table('activity_log')->where('id', $rowId)->value('content_hash'))
        ->and(verifyChains()['exit'])->toBe(0);
})->with(['package anonymiser' => false, 'product anonymiser' => true]);

it('rejects scoped erasure proof moved to another chain before sealing', function (?string $newOrganisation, ?string $newChain): void {
    $person = AuthenticatableRecord::query()->create(['name' => 'Ada Lovelace']);
    chainRow(ORGANISATION_A, attributes: ['causer_type' => $person->getMorphClass(), 'causer_id' => (string) $person->getKey()]);
    sealChains();
    app(AuditEraser::class)->erase((string) $person->getKey(), (string) Str::uuid7(), AuditEraser::ANONYMISE, organisationId: ORGANISATION_A);

    DB::table('activity_log')->where('is_erasure_record', true)
        ->update(['organisation_id' => $newOrganisation, 'chain_key' => $newChain]);

    expect(verifyChains())->toMatchArray(['exit' => 1]);
})->with([
    'wrong chain and organisation' => [ORGANISATION_B, ORGANISATION_B],
    'null chain and organisation' => [null, null],
    'wrong chain' => [ORGANISATION_A, ORGANISATION_B],
    'wrong organisation' => [ORGANISATION_B, ORGANISATION_A],
]);

it('reports when a scoped proof references sealed evidence outside its organisation chain', function (?string $chainKey, ?string $organisationId): void {
    $id = chainRow($organisationId, attributes: ['chain_key' => $chainKey]);
    sealChains();
    $publicId = DB::table('activity_log')->where('id', $id)->value('public_id');

    ActivityChainService::recordErasure(DB::connection(), 'activity_log', config(), [$publicId], ORGANISATION_A);

    expect(verifyChains())
        ->toMatchArray(['exit' => 1])
        ->output->toContain('erasure proof belongs to a different organisation chain');
})->with([
    'wrong chain' => [ORGANISATION_B, ORGANISATION_A],
    'wrong organisation' => [ORGANISATION_A, ORGANISATION_B],
]);
