<?php

declare(strict_types=1);

use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\Context;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Qiick\Audit\AuditContext;
use Qiick\Audit\Data\AuditActorData;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\ActivityChainService;
use Qiick\Audit\Tests\Support\CreatesKeyedRecordTables;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;
use Qiick\Audit\Tests\Support\Models\UuidKeyedRecord;
use Spatie\Activitylog\Support\ActivityBuffer;

/*
 * The entry that closes an erasure is written after the person's rows were
 * scrubbed, often inside the request of that same person. Nothing scrubs it
 * later, so it must not name them or their request.
 */

uses(DatabaseMigrations::class);

const ERASURE_KEY_UUID = '0193a3b0-7c1d-7000-8000-00000000000a';
const ERASURE_PRINCIPAL_UUID = '0193a3b0-7c1d-7000-8000-00000000000b';

beforeEach(fn () => CreatesKeyedRecordTables::create());

/** Erases the signed-in person's account in their own request and returns the raw entry. */
function entryOfSelfErasure(Closure $writeEntry, bool $isCredentialBound = false): stdClass
{
    $person = AuthenticatableRecord::query()->create(['name' => 'person']);
    Route::delete('/account', function () use ($writeEntry, $person, $isCredentialBound) {
        Context::add('request_id', 'request-of-the-person');

        if ($isCredentialBound) {
            AuditContext::bindCredential(new AuditActorData(
                $person, 'api_key', ERASURE_KEY_UUID, 'qk_live_ab12', ERASURE_PRINCIPAL_UUID,
                actorPrincipalPublicId: ERASURE_PRINCIPAL_UUID, ownerPrincipalPublicId: ERASURE_PRINCIPAL_UUID,
            ));
        }

        $writeEntry();

        return response()->noContent();
    });

    test()->actingAs($person)
        ->withServerVariables(['REMOTE_ADDR' => '203.0.113.50'])
        ->withHeader('User-Agent', 'PersonalBrowser/1.0')
        ->delete('/account')->assertNoContent();
    app(ActivityBuffer::class)->flush();

    return DB::table('activity_log')->orderByDesc('id')->first();
}

dataset('entry writers', [
    'Activity::create()' => [fn (string $event): Closure => fn () => Activity::query()->create(['event' => $event, 'description' => 'User erased', 'properties' => ['case' => 7, 'ip' => '203.0.113.50']])],
    'activity()->log()' => [fn (string $event): Closure => fn () => activity('erasure')->event($event)->withProperties(['case' => 7])->log('User erased')],
    'the activity buffer' => [function (string $event): Closure {
        config()->set('activitylog.buffer.enabled', true);

        return fn () => activity('erasure')->event($event)->withProperties(['case' => 7])->log('User erased');
    }],
]);

it('stores the entry that closes an erasure without the person or their request', function (Closure $writer, string $event, bool $isCredentialBound): void {
    $row = entryOfSelfErasure($writer($event), $isCredentialBound);

    expect($row->event)->toBe($event)
        ->and(json_decode((string) $row->properties, true, flags: JSON_THROW_ON_ERROR))->toBe(['case' => 7]);

    foreach (['causer_type', 'causer_id', 'causer_morph_uuid', 'actor_principal_public_id', 'owner_principal_public_id', 'api_key_id', 'api_key_created_by', 'request_id'] as $column) {
        expect($row->{$column})->toBeNull();
    }
})->with('entry writers')->with(['erasure_completed', 'erasure.completed'])->with(['session' => false, 'credential' => true]);

it('still attributes every other entry of the same request', function (Closure $writer): void {
    $row = entryOfSelfErasure($writer('erasure_requested'));

    expect(json_decode((string) $row->properties, true, flags: JSON_THROW_ON_ERROR))
        ->toEqual(['case' => 7, 'ip' => '203.0.113.50', 'user_agent' => 'PersonalBrowser/1.0', 'actor_kind' => 'web_session'])
        ->and($row->request_id)->toBe('request-of-the-person');
})->with('entry writers');

it('removes the actor and request a caller set on the entry that closes an erasure', function (): void {
    $organisationId = '0193a3b0-7c1d-7000-8000-00000000000c';
    $subject = AuthenticatableRecord::query()->create(['name' => 'case']);
    $reservedKeys = [
        'ip', 'user_agent', 'actor_kind', 'api_key_id', 'api_key_prefix', 'api_key_created_by', 'oauth_client_id', 'impersonator_id',
        ActivityChainService::ERASED_IDS_PROPERTY, ActivityChainService::ERASED_ROWS_PROPERTY, ActivityChainService::ERASURE_ORGANISATION_PROPERTY,
    ];
    $columns = ['actor_principal_public_id', 'owner_principal_public_id', 'request_id', 'api_key_id', 'api_key_created_by', 'causer_morph_uuid'];

    activity()->event('erasure_completed')->performedOn($subject)
        ->withProperties(['case' => 7, ...array_fill_keys($reservedKeys, ERASURE_KEY_UUID)])
        ->tap(function (Activity $activity) use ($columns, $organisationId): void {
            $activity->organisation_id = strtoupper($organisationId);

            foreach ($columns as $column) {
                $activity->setAttribute($column, ERASURE_KEY_UUID);
            }
        })->log('User erased');

    $row = DB::table('activity_log')->first();
    expect(json_decode((string) $row->properties, true, flags: JSON_THROW_ON_ERROR))->toBe(['case' => 7])
        ->and($row->organisation_id)->toBe($organisationId)
        ->and($row->subject_id)->toBe((string) $subject->getKey());

    foreach ($columns as $column) {
        expect($row->{$column})->toBeNull();
    }
});

it('keeps the UUID of the subject of the entry that closes an erasure in its lookup column', function (): void {
    activity()->event('erasure_completed')->performedOn((new UuidKeyedRecord)->forceFill(['id' => ERASURE_KEY_UUID]))->log('User erased');

    expect(DB::table('activity_log')->value('subject_morph_uuid'))->toBe(ERASURE_KEY_UUID);
});
