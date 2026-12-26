<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\Audit\Anonymisation\ActivityAnonymiser;
use Qiick\Audit\Audit;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Exceptions\AuditWriteException;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;

/*
 * Findings of the second aggressive pass on develop after 1.0.0-rc.11
 * (25 Dec 2026). OversizedEntryTest covers the one about large entries.
 */

uses(DatabaseMigrations::class);

const NIGHT2_USER_ID = '430000';
const NIGHT2_USER_PUBLIC_ID = 'adadefad-cafe-401a-8cfa-00badca11d01';
const NIGHT2_KEY_PUBLIC_ID = 'adadefad-cafe-401a-8cfa-00badca11d02';

beforeEach(function (): void {
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
    Relation::morphMap(['user' => AuthenticatableRecord::class]);
});

afterEach(function (): void {
    Relation::morphMap([], false);
});

/** @param array<string, mixed> $attributes */
function night2Row(array $attributes = []): int
{
    return (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'log_name' => 'auth',
        'event' => 'updated',
        'description' => 'Ada Lovelace changed settings',
        'properties' => '{"reason":"kept"}',
        'schema_version' => 2,
        'causer_type' => 'user',
        'causer_id' => NIGHT2_USER_ID,
        'created_at' => now('UTC')->subDay(),
        ...$attributes,
    ]);
}

it('does not call a failure a deadlock because a stored value says so', function (): void {
    $dataTooLong = new PDOException("SQLSTATE[22001]: String data, right truncated: 1406 Data too long for column 'event' at row 1");
    $dataTooLong->errorInfo = ['22001', 1406, "Data too long for column 'event' at row 1"];
    // Laravel puts the bound values in the message of its exception.
    $failure = AuditWriteException::fromDatabaseException(new QueryException(
        'mysql',
        'insert into `activity_log` (`description`, `event`) values (?, ?)',
        ['deadlock detected', str_repeat('x', 300)],
        $dataTooLong,
    ));

    expect($failure->getMessage())->not->toContain('deadlock')
        ->and($failure->context())->toBe(['sql_state' => '22001', 'driver_error_code' => 1406]);
});

it('erases the API key UUID in a batch that follows the README, as a full erasure does', function (): void {
    $attributes = [
        // Already anonymised, as a batch of rc.11 left it.
        'anonymised_at' => now('UTC')->subHour(),
        'properties' => json_encode(['api_key_id' => NIGHT2_KEY_PUBLIC_ID, 'api_key_prefix' => 'ak_ada', 'actor_kind' => 'api_key'], JSON_THROW_ON_ERROR),
        'api_key_id' => NIGHT2_KEY_PUBLIC_ID,
    ];
    $id = night2Row($attributes);
    $subject = new ErasureSubjectData([new MorphReferenceData('user', NIGHT2_USER_ID)], Audit::erasureTombstone(), ['Ada Lovelace']);

    // The spelling of a UUID does not matter.
    $batch = app(ActivityAnonymiser::class)->anonymiseBatch($subject, [NIGHT2_USER_PUBLIC_ID, strtoupper(NIGHT2_KEY_PUBLIC_ID)]);

    $fullyErasedId = night2Row($attributes);
    app(AuditEraser::class)->erase(NIGHT2_USER_ID, NIGHT2_USER_PUBLIC_ID, AuditEraser::ANONYMISE, [NIGHT2_KEY_PUBLIC_ID], ['Ada Lovelace']);
    $columns = ['description', 'properties', 'api_key_id', 'api_key_created_by'];
    $row = DB::table('activity_log')->where('id', $id)->first($columns);

    expect($batch->anonymisedRows)->toBe(1)
        ->and($row->properties)->not->toContain(NIGHT2_KEY_PUBLIC_ID)
        ->and($row->api_key_id)->toBeNull()
        ->and($row)->toEqual(DB::table('activity_log')->where('id', $fullyErasedId)->first($columns));
});

it('refuses a public id that is not a UUID before it reaches the database', function (): void {
    night2Row();

    // PostgreSQL answers such a value with a QueryException that carries it, and aborts the caller's transaction.
    expect(fn () => DB::transaction(fn () => Audit::recordErasure(['not-a-uuid'])))
        ->toThrow(InvalidArgumentException::class);
});

it('refuses to change a stored entry through increment() and decrement()', function (string $method, array $arguments): void {
    $activity = activity()->log('written once');

    expect(fn () => $activity->{$method}(...$arguments))->toThrow(LogicException::class, 'written once')
        ->and(DB::table('activity_log')->where('id', $activity->id)->value('description'))->toBe('written once');
})->with([
    'increment' => ['increment', ['schema_version', 1, ['description' => 'changed']]],
    'decrementQuietly' => ['decrementQuietly', ['schema_version', 1, ['description' => 'changed']]],
    // Laravel 12 has no incrementEach() on the model.
    ...(method_exists(Model::class, 'incrementEach') ? ['incrementEach' => ['incrementEach', [['schema_version' => 1], ['description' => 'changed']]]] : []),
]);
