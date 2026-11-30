<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Mockery;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Events\ActivityAnonymisedEvent;
use Qiick\Audit\Events\SubjectErasedEvent;
use Qiick\Audit\Export\AuditExporter;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;

/*
 * F37 export of the one store the package holds: the same rows, morph refs and
 * organisation scope the eraser selects, read only, with no internal id and no
 * secret value. The X numbers are this package's exporter checks, not the C
 * catalogue's product checks.
 */

uses(DatabaseMigrations::class);

const EXPORT_USER_KEY = '420000';
const EXPORT_PUBLIC_ID = 'ada0e476-6b5d-4c30-9d49-aa1e7f5e9b91';
const EXPORT_CREDENTIAL_ID = 'b8f2c6f0-9d79-4a0a-8c60-9d5f0f2f0a11';
const EXPORT_ORGANISATION_ID = '0d1a7f93-71b0-4ef2-a21b-1e8e7fbf4ba1';

/** @var list<string> */
const EXPORTED_COLUMNS = [
    'public_id',
    'log_name',
    'description',
    'event',
    'subject_type',
    'subject_id',
    'causer_type',
    'causer_id',
    'organisation_id',
    'attribute_changes',
    'properties',
    'schema_version',
    'request_id',
    'trace_id',
    'content_hash',
    'previous_hash',
    'batch_uuid',
    'anonymised_at',
    'created_at',
    'updated_at',
];

beforeEach(function (): void {
    Relation::morphMap(['user' => AuthenticatableRecord::class]);
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
});

afterEach(function (): void {
    Relation::morphMap([], false);
});

/**
 * @param  array<string, mixed>  $attributes
 */
function seedExporterRow(array $attributes = []): array
{
    $row = [
        'public_id' => (string) Str::uuid7(),
        'log_name' => 'default',
        'description' => 'Ada signed in',
        'event' => 'signed-in',
        'subject_type' => null,
        'subject_id' => null,
        'causer_type' => 'user',
        'causer_id' => EXPORT_USER_KEY,
        'organisation_id' => null,
        'attribute_changes' => null,
        'properties' => null,
        'schema_version' => 1,
        'request_id' => null,
        'trace_id' => null,
        'content_hash' => null,
        'previous_hash' => null,
        'batch_uuid' => null,
        'anonymised_at' => null,
        'created_at' => '2026-11-30 09:00:00',
        'updated_at' => '2026-11-30 09:00:00',
        ...$attributes,
    ];
    $row['id'] = DB::table('activity_log')->insertGetId($row);

    return $row;
}

/** @return array<string, mixed> */
function exportedRow(array $attributes = []): array
{
    $row = seedExporterRow($attributes);
    $export = app(AuditExporter::class)->export(EXPORT_USER_KEY, EXPORT_PUBLIC_ID);

    return collect($export['activity_log']['rows'])
        ->firstWhere('public_id', $row['public_id']);
}

it('X1: exports the observed store that the eraser anonymises', function (): void {
    $own = seedExporterRow();

    $export = app(AuditExporter::class)->export(EXPORT_USER_KEY, EXPORT_PUBLIC_ID);

    expect(array_keys($export))->toBe(['activity_log'])
        ->and($export['activity_log']['basis'])->toBe('observed')
        ->and($export['activity_log']['rows'])->toHaveCount(1)
        ->and($export['activity_log']['rows'][0]['public_id'])->toBe($own['public_id']);
});

it('X2: omits the internal id and redacts secrets in both JSON columns', function (): void {
    $row = exportedRow([
        'properties' => json_encode([
            'name' => 'Ada Lovelace',
            'password' => 'hunter2',
            'nested' => ['api_key' => 'key-secret'],
            'source' => 'a/bé',
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        'attribute_changes' => json_encode([
            'attributes' => ['name' => 'Ada', 'token' => 'token-secret'],
        ], JSON_THROW_ON_ERROR),
    ]);
    $properties = json_decode((string) $row['properties'], true, 512, JSON_THROW_ON_ERROR);
    $changes = json_decode((string) $row['attribute_changes'], true, 512, JSON_THROW_ON_ERROR);

    expect($row)->not->toHaveKey('id')
        ->and($properties)->toBe([
            'name' => 'Ada Lovelace',
            'password' => '[redacted]',
            'nested' => ['api_key' => '[redacted]'],
            'source' => 'a/bé',
        ])
        ->and($changes)->toBe(['attributes' => ['name' => 'Ada', 'token' => '[redacted]']])
        // JSON flags are part of the wire format: quotes are escaped, slashes
        // and Unicode are not.
        ->and($row['properties'])->toContain('"source":"a/bé"');
});

it('X3: matches morph refs and credential public ids case-insensitively', function (): void {
    $morph = seedExporterRow(['description' => 'morph ref']);
    $classMorph = seedExporterRow([
        'causer_type' => AuthenticatableRecord::class,
        'description' => 'class-name morph ref',
    ]);
    $credential = seedExporterRow([
        'causer_type' => 'api-key',
        'causer_id' => strtoupper(EXPORT_CREDENTIAL_ID),
        'description' => 'credential',
    ]);
    $createdBy = seedExporterRow([
        'causer_type' => 'document',
        'causer_id' => 'other',
        'subject_type' => 'user',
        'subject_id' => EXPORT_USER_KEY,
        'description' => 'created by credential',
        'properties' => json_encode(['api_key_created_by' => strtoupper(EXPORT_CREDENTIAL_ID)], JSON_THROW_ON_ERROR),
    ]);
    $unrelated = seedExporterRow([
        'causer_type' => 'document',
        'causer_id' => 'other',
        'description' => 'unrelated',
        'properties' => json_encode(['api_key_id' => 'c3f4b9e1-4f2f-4c4e-b8fb-8c9d8e06f9b0'], JSON_THROW_ON_ERROR),
    ]);

    $rows = app(AuditExporter::class)->export(EXPORT_USER_KEY, EXPORT_PUBLIC_ID, [EXPORT_CREDENTIAL_ID])['activity_log']['rows'];
    $publicIds = array_column($rows, 'public_id');

    expect($publicIds)->toContain(
        $morph['public_id'],
        $classMorph['public_id'],
        $credential['public_id'],
        $createdBy['public_id'],
    )->and($publicIds)->not->toContain($unrelated['public_id']);
});

it('X4: reads without changing rows, memo state or dispatching an event', function (): void {
    seedExporterRow();
    $before = DB::table('activity_log')->orderBy('id')->get()->toArray();
    Event::fake([ActivityAnonymisedEvent::class, SubjectErasedEvent::class]);

    app(AuditExporter::class)->export(EXPORT_USER_KEY, EXPORT_PUBLIC_ID);

    expect(DB::table('activity_log')->orderBy('id')->get()->toArray())->toEqual($before);
    Event::assertNotDispatched(ActivityAnonymisedEvent::class);
    Event::assertNotDispatched(SubjectErasedEvent::class);
});

it('X5: returns JSON-encodable scalar rows with UTC dates', function (): void {
    $row = exportedRow(['anonymised_at' => '2026-11-30 10:00:00', 'updated_at' => null]);
    $export = app(AuditExporter::class)->export(EXPORT_USER_KEY, EXPORT_PUBLIC_ID);
    $json = json_encode($export, JSON_THROW_ON_ERROR);

    expect(json_decode($json, true, 512, JSON_THROW_ON_ERROR))->toBe($export)
        ->and(array_keys($row))->toEqualCanonicalizing(EXPORTED_COLUMNS)
        ->and($row['created_at'])->toBe('2026-11-30T09:00:00Z')
        ->and($row['anonymised_at'])->toBe('2026-11-30T10:00:00Z')
        ->and($row['updated_at'])->toBeNull()
        ->and($row['schema_version'])->toBe(1)
        ->and($row['attribute_changes'])->toBeNull()
        ->and($row['properties'])->toBeNull();

    foreach ($export['activity_log']['rows'] as $exportedRow) {
        foreach ($exportedRow as $value) {
            expect(is_scalar($value) || $value === null)->toBeTrue();
        }
    }
});

it('X6: confines a scoped export to the organisation', function (): void {
    $scoped = seedExporterRow(['organisation_id' => EXPORT_ORGANISATION_ID]);
    seedExporterRow(['organisation_id' => 'e4e0b521-3a10-4dd7-9ce5-a16a9f493c11']);
    seedExporterRow(['organisation_id' => null]);

    $rows = app(AuditExporter::class)->export(EXPORT_USER_KEY, EXPORT_PUBLIC_ID, organisationId: EXPORT_ORGANISATION_ID)['activity_log']['rows'];

    expect($rows)->toHaveCount(1)
        ->and($rows[0]['public_id'])->toBe($scoped['public_id'])
        ->and($rows[0]['organisation_id'])->toBe(EXPORT_ORGANISATION_ID);

    $uppercase = app(AuditExporter::class)->export(
        EXPORT_USER_KEY,
        EXPORT_PUBLIC_ID,
        organisationId: strtoupper(EXPORT_ORGANISATION_ID),
    )['activity_log']['rows'];

    expect(array_column($uppercase, 'public_id'))->toBe([$scoped['public_id']]);
});

it('X7: validates the subject keys and the deployment before reading rows', function (string $userKey, string $userPublicId, array $publicIds, ?string $organisationId): void {
    $exporter = app(AuditExporter::class);

    expect(fn () => $exporter->export($userKey, $userPublicId, $publicIds, $organisationId))
        ->toThrow(InvalidArgumentException::class);
})->with([
    'empty user key' => ['  ', EXPORT_PUBLIC_ID, [], null],
    'invalid public id' => [EXPORT_USER_KEY, 'not-a-uuid', [], null],
    'non-string credential id' => [EXPORT_USER_KEY, EXPORT_PUBLIC_ID, [123], null],
    'invalid credential id' => [EXPORT_USER_KEY, EXPORT_PUBLIC_ID, ['not-a-uuid'], null],
    'invalid organisation id' => [EXPORT_USER_KEY, EXPORT_PUBLIC_ID, [], 'not-a-uuid'],
]);

it('X7: refuses a deployment without an Eloquent user model', function (): void {
    config()->set('auth.providers.users.model', stdClass::class);

    expect(fn () => app(AuditExporter::class)->export(EXPORT_USER_KEY, EXPORT_PUBLIC_ID))
        ->toThrow(LogicException::class, 'Audit erasure requires an Eloquent model');
});

it('X8: rethrows a database failure without exposing the statement or bound values', function (): void {
    $connection = DB::connection();
    $isArmed = true;
    $connection->beforeExecuting(function (string $sql) use ($connection, &$isArmed): void {
        if ($isArmed) {
            $isArmed = false;

            throw new QueryException($connection->getName(), $sql, [EXPORT_PUBLIC_ID], new RuntimeException('SQL failed'));
        }
    });

    try {
        app(AuditExporter::class)->export(EXPORT_USER_KEY, EXPORT_PUBLIC_ID);
        test()->fail('The query failure was swallowed.');
    } catch (RuntimeException $exception) {
        expect($exception->getMessage())->toBe('The audit export could not read its database rows.')
            ->and($exception->getPrevious())->toBeNull();
    }
});

it('X9: uses the anonymiser contract selection and fails closed on unusable stored values', function (): void {
    $anonymiser = Mockery::mock(AuditAnonymiserContract::class);
    $anonymiser->shouldReceive('ownedRowsForExport')->once()->andReturn([[
        'public_id' => EXPORT_PUBLIC_ID,
        'description' => 'contract selection',
        'schema_version' => 'not-an-integer',
        'attribute_changes' => null,
        'properties' => 'null',
        'created_at' => null,
        'updated_at' => 0,
        'anonymised_at' => '',
    ]]);
    app()->instance(AuditAnonymiserContract::class, $anonymiser);

    $row = app(AuditExporter::class)->export(EXPORT_USER_KEY, EXPORT_PUBLIC_ID)['activity_log']['rows'][0];

    expect($row['description'])->toBe('contract selection')
        ->and($row['schema_version'])->toBe(0)
        ->and($row['attribute_changes'])->toBeNull()
        ->and($row['properties'])->toBe('null')
        ->and($row['created_at'])->toBeNull()
        ->and($row['updated_at'])->toBeNull()
        ->and($row['anonymised_at'])->toBeNull();
});
