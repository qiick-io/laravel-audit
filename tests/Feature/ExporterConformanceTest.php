<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Str;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Events\ActivityAnonymisedEvent;
use Qiick\Audit\Events\SubjectErasedEvent;
use Qiick\Audit\Exceptions\AuditExportException;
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
const REFERENCED_COLUMNS = [
    'scope',
    'basis',
    'public_id',
    'log_name',
    'event',
    'subject_type',
    'causer_type',
    'schema_version',
    'created_at',
];

/** @var list<string> */
const EXPORTED_COLUMNS = [
    'scope',
    'basis',
    'public_id',
    'log_name',
    'description',
    'event',
    'subject_type',
    'subject_id',
    'causer_type',
    'causer_id',
    'actor_principal_public_id',
    'owner_principal_public_id',
    'organisation_id',
    'attribute_changes',
    'properties',
    'schema_version',
    'request_id',
    'trace_id',
    'content_hash',
    'previous_hash',
    'chain_key',
    'batch_uuid',
    'retain_until',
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
        'subject_type' => 'user',
        'subject_id' => EXPORT_USER_KEY,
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

/**
 * Collect a streamed export so the existing list assertions still apply.
 *
 * @param  list<string>  $publicIds
 * @return array{activity_log: array{basis: 'observed', rows: list<array<string, mixed>>}}
 */
function materialisedAuditExport(
    string $userId,
    string $userPublicId,
    array $publicIds = [],
    ?string $organisationId = null,
): array {
    $export = app(AuditExporter::class)->export($userId, $userPublicId, $publicIds, $organisationId);
    $export['activity_log']['rows'] = iterator_to_array($export['activity_log']['rows'], false);

    return $export;
}

/** @return array<string, mixed> */
function exportedRow(array $attributes = []): array
{
    $row = seedExporterRow($attributes);
    $export = materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID);

    return collect($export['activity_log']['rows'])
        ->firstWhere('public_id', $row['public_id']);
}

it('X1: exports the observed store that the eraser anonymises', function (): void {
    $own = seedExporterRow();

    $export = materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID);

    expect(array_keys($export))->toBe(['activity_log'])
        ->and($export['activity_log']['basis'])->toBe('observed')
        ->and($export['activity_log']['rows'])->toHaveCount(1)
        ->and($export['activity_log']['rows'][0]['scope'])->toBe('own')
        ->and($export['activity_log']['rows'][0]['basis'])->toBe('provided')
        ->and($export['activity_log']['rows'][0]['public_id'])->toBe($own['public_id']);
});

it('X2: marks the person’s secrets, omits internal digests and drops the internal id', function (): void {
    $row = exportedRow([
        'properties' => json_encode([
            // An internal key before any kept key proves the scan continues,
            // not stops, when it omits security material.
            'key_hash' => 'key-digest',
            'name' => 'Ada Lovelace',
            'password' => 'hunter2',
            'webhook_secret' => 'user-configured-secret',
            'settings->secret' => 'path-secret',
            'nested' => ['api_key' => 'key-secret', 'token_hash' => 'token-digest'],
            'source' => 'a/bé',
            'Token_Hash' => 'mixed-case-digest',
            'SIGNATURE-Header' => 'signature-header-material',
            'digest.value' => 'dotted-digest',
            'nonce token' => 'spaced-nonce',
            'previous_key_hash' => 'old-key-digest',
            'password_hash' => 'password-digest',
            'private_key' => 'private-material',
            'signing_secret' => 'signing-material',
            'signature' => 'signature-material',
            'hmac' => 'hmac-material',
            'digest' => 'digest-material',
            'replay_key' => 'replay-material',
            'nonce' => 'nonce-material',
        ], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        'attribute_changes' => json_encode([
            'attributes' => ['name' => 'Ada', 'token' => 'token-secret', 'token_hash' => 'change-digest'],
        ], JSON_THROW_ON_ERROR),
    ]);
    $properties = json_decode((string) $row['properties'], true, 512, JSON_THROW_ON_ERROR);
    $changes = json_decode((string) $row['attribute_changes'], true, 512, JSON_THROW_ON_ERROR);

    expect($row)->not->toHaveKey('id')
        // MySQL and PostgreSQL canonicalise JSON key order: compare as sets.
        ->and($properties)->toEqualCanonicalizing([
            'name' => 'Ada Lovelace',
            'password' => ['value' => null, 'secret' => true],
            'webhook_secret' => ['value' => null, 'secret' => true],
            'settings->secret' => ['value' => null, 'secret' => true],
            'nested' => ['api_key' => ['value' => null, 'secret' => true]],
            'source' => 'a/bé',
        ])
        ->and($changes)->toEqualCanonicalizing([
            'attributes' => ['name' => 'Ada', 'token' => ['value' => null, 'secret' => true]],
        ])
        ->and($row['properties'])->not->toContain('digest')
        ->and($row['properties'])->not->toContain('Token_Hash')
        ->and($row['properties'])->not->toContain('SIGNATURE-Header')
        ->and($row['properties'])->not->toContain('dotted-digest')
        ->and($row['properties'])->not->toContain('spaced-nonce')
        ->and($row['properties'])->not->toContain('private-material')
        ->and($row['properties'])->not->toContain('signing-material')
        ->and($row['properties'])->not->toContain('signature-material')
        ->and($row['properties'])->not->toContain('hmac-material')
        ->and($row['properties'])->not->toContain('digest-material')
        ->and($row['properties'])->not->toContain('replay-material')
        ->and($row['properties'])->not->toContain('nonce-material')
        // JSON flags are part of the wire format: quotes are escaped, slashes
        // and Unicode are not.
        ->and($row['properties'])->toContain('"source":"a/bé"');
});

it('X3: matches morph refs and credential public ids case-insensitively', function (): void {
    $morph = seedExporterRow(['description' => 'morph ref']);
    $classMorph = seedExporterRow([
        'subject_type' => 'document',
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
        'subject_type' => null,
        'subject_id' => null,
        'causer_type' => 'document',
        'causer_id' => 'other',
        'description' => 'unrelated',
        'properties' => json_encode(['api_key_id' => 'c3f4b9e1-4f2f-4c4e-b8fb-8c9d8e06f9b0'], JSON_THROW_ON_ERROR),
    ]);

    $rows = collect(materialisedAuditExport(
        EXPORT_USER_KEY,
        EXPORT_PUBLIC_ID,
        [EXPORT_CREDENTIAL_ID],
    )['activity_log']['rows'])->keyBy('public_id');
    $publicIds = $rows->keys()->all();

    expect($publicIds)->toContain(
        $morph['public_id'],
        $classMorph['public_id'],
        $credential['public_id'],
        $createdBy['public_id'],
    )->and($publicIds)->not->toContain($unrelated['public_id'])
        ->and($rows[$morph['public_id']]['scope'])->toBe('own')
        ->and($rows[$classMorph['public_id']]['scope'])->toBe('reference')
        ->and($rows[$classMorph['public_id']]['basis'])->toBe('provided');
});

it('X4: reads without changing rows, memo state or dispatching an event', function (): void {
    seedExporterRow();
    $before = DB::table('activity_log')->orderBy('id')->get()->toArray();
    Event::fake([ActivityAnonymisedEvent::class, SubjectErasedEvent::class]);

    materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID);

    expect(DB::table('activity_log')->orderBy('id')->get()->toArray())->toEqual($before);
    Event::assertNotDispatched(ActivityAnonymisedEvent::class);
    Event::assertNotDispatched(SubjectErasedEvent::class);
});

it('X5: returns JSON-encodable scalar rows with UTC dates', function (): void {
    $row = exportedRow(['anonymised_at' => '2026-11-30 10:00:00', 'updated_at' => null]);
    $export = materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID);
    $json = json_encode($export, JSON_THROW_ON_ERROR);

    expect(json_decode($json, true, 512, JSON_THROW_ON_ERROR))->toBe($export)
        ->and(array_keys($row))->toEqualCanonicalizing(EXPORTED_COLUMNS)
        ->and($row['scope'])->toBe('own')
        ->and($row['basis'])->toBe('provided')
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

    $rows = materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID, organisationId: EXPORT_ORGANISATION_ID)['activity_log']['rows'];

    expect($rows)->toHaveCount(1)
        ->and($rows[0]['public_id'])->toBe($scoped['public_id'])
        ->and($rows[0]['organisation_id'])->toBe(EXPORT_ORGANISATION_ID);

    $uppercase = materialisedAuditExport(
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
        materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID);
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
        'subject_type' => 'user',
        'subject_id' => EXPORT_USER_KEY,
        'description' => 'contract selection',
        'schema_version' => '0',
        'attribute_changes' => null,
        'properties' => 'null',
        'created_at' => null,
        'updated_at' => 0,
        'anonymised_at' => '',
    ]]);
    app()->instance(AuditAnonymiserContract::class, $anonymiser);

    $row = materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID)['activity_log']['rows'][0];

    expect($row['description'])->toBe('contract selection')
        ->and($row['schema_version'])->toBe(0)
        ->and($row['attribute_changes'])->toBeNull()
        ->and($row['properties'])->toBe('null')
        ->and($row['created_at'])->toBeNull()
        ->and($row['updated_at'])->toBeNull()
        ->and($row['anonymised_at'])->toBeNull();
});

it('X10: exports a row the person authored about somebody else as a reference only', function (): void {
    $row = seedExporterRow([
        'description' => 'Ada updated Bob Lovelace',
        'event' => 'updated',
        'subject_type' => 'user',
        'subject_id' => '990000',
        'causer_type' => 'user',
        'causer_id' => EXPORT_USER_KEY,
        'organisation_id' => EXPORT_ORGANISATION_ID,
        'properties' => json_encode(['name' => 'Bob Lovelace', 'password' => 'bob-secret'], JSON_THROW_ON_ERROR),
        'attribute_changes' => json_encode(['attributes' => ['name' => 'Bob Lovelace']], JSON_THROW_ON_ERROR),
        'request_id' => 'request-about-bob',
    ]);

    $export = materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID);
    $exported = collect($export['activity_log']['rows'])->firstWhere('public_id', $row['public_id']);

    expect(array_keys($exported))->toEqualCanonicalizing(REFERENCED_COLUMNS)
        ->and($exported['scope'])->toBe('reference')
        ->and($exported['basis'])->toBe('provided')
        ->and($exported['public_id'])->toBe($row['public_id'])
        ->and($exported['subject_type'])->toBe('user')
        ->and($exported['event'])->toBe('updated')
        ->and($exported['created_at'])->toBe('2026-11-30T09:00:00Z')
        ->and(array_key_exists('description', $exported))->toBeFalse()
        ->and(array_key_exists('properties', $exported))->toBeFalse()
        ->and(array_key_exists('attribute_changes', $exported))->toBeFalse()
        ->and(array_key_exists('organisation_id', $exported))->toBeFalse()
        ->and(array_key_exists('request_id', $exported))->toBeFalse();

    $json = json_encode($export, JSON_THROW_ON_ERROR);

    expect($json)->not->toContain('Bob Lovelace')
        ->and($json)->not->toContain('bob-secret')
        ->and($json)->not->toContain('990000')
        ->and($json)->not->toContain('request-about-bob');
});

it('X11: exports the full row when the person is the subject, whoever caused it', function (): void {
    $row = seedExporterRow([
        'description' => 'Bob acted on Ada',
        'event' => 'updated',
        'causer_type' => 'user',
        'causer_id' => '990000',
        'properties' => json_encode(['name' => 'Ada Lovelace', 'password' => 'ada-secret'], JSON_THROW_ON_ERROR),
    ]);

    $exported = collect(materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID)['activity_log']['rows'])
        ->firstWhere('public_id', $row['public_id']);

    expect($exported['scope'])->toBe('own')
        ->and($exported['basis'])->toBe('observed')
        ->and(array_keys($exported))->toEqualCanonicalizing(EXPORTED_COLUMNS)
        ->and($exported['description'])->toBe('Bob acted on Ada')
        ->and(json_decode((string) $exported['properties'], true, 512, JSON_THROW_ON_ERROR))
        ->toEqualCanonicalizing([
            'name' => 'Ada Lovelace',
            'password' => ['value' => null, 'secret' => true],
        ]);
});

it('X12: exports an owned credential in full and a credential the person created as a reference', function (): void {
    $ownedCredential = seedExporterRow([
        'subject_type' => null,
        'subject_id' => null,
        'causer_type' => 'document',
        'causer_id' => 'other',
        'description' => 'Ada used her key',
        'properties' => json_encode(['api_key_id' => strtoupper(EXPORT_CREDENTIAL_ID)], JSON_THROW_ON_ERROR),
    ]);
    $createdCredential = seedExporterRow([
        'subject_type' => null,
        'subject_id' => null,
        'causer_type' => 'document',
        'causer_id' => 'other',
        'description' => 'Ada created a key for Bob',
        'properties' => json_encode([
            'api_key_created_by' => strtoupper(EXPORT_CREDENTIAL_ID),
            'api_key_id' => 'c3f4b9e1-4f2f-4c4e-b8fb-8c9d8e06f9b0',
            'name' => 'Bob Lovelace',
        ], JSON_THROW_ON_ERROR),
    ]);

    $rows = collect(materialisedAuditExport(
        EXPORT_USER_KEY,
        EXPORT_PUBLIC_ID,
        [EXPORT_CREDENTIAL_ID],
    )['activity_log']['rows'])->keyBy('public_id');

    expect($rows[$ownedCredential['public_id']]['scope'])->toBe('own')
        ->and($rows[$ownedCredential['public_id']]['basis'])->toBe('observed')
        ->and($rows[$createdCredential['public_id']]['scope'])->toBe('reference')
        ->and($rows[$createdCredential['public_id']]['basis'])->toBe('provided')
        ->and(array_key_exists('properties', $rows[$createdCredential['public_id']]))->toBeFalse()
        ->and(array_key_exists('description', $rows[$createdCredential['public_id']]))->toBeFalse();
});

it('X13: treats a mismatched subject morph as a reference even when its id matches', function (): void {
    $row = seedExporterRow([
        'description' => 'Ada acted through a document ref',
        'subject_type' => 'document',
        'subject_id' => EXPORT_USER_KEY,
        'causer_type' => 'user',
        'causer_id' => EXPORT_USER_KEY,
    ]);

    $exported = collect(materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID)['activity_log']['rows'])
        ->firstWhere('public_id', $row['public_id']);

    expect($exported['scope'])->toBe('reference')
        ->and($exported['basis'])->toBe('provided')
        ->and(array_key_exists('description', $exported))->toBeFalse();
});

it('X14: exports a row whose subject is one of the person’s public ids', function (): void {
    $row = seedExporterRow([
        'description' => 'Ada used her key',
        'subject_type' => 'api-key',
        'subject_id' => strtoupper(EXPORT_CREDENTIAL_ID),
        'causer_type' => 'document',
        'causer_id' => 'other',
    ]);

    $exported = collect(materialisedAuditExport(
        EXPORT_USER_KEY,
        EXPORT_PUBLIC_ID,
        [EXPORT_CREDENTIAL_ID],
    )['activity_log']['rows'])->firstWhere('public_id', $row['public_id']);

    expect($exported['scope'])->toBe('own')
        ->and($exported['basis'])->toBe('observed')
        ->and(array_keys($exported))->toEqualCanonicalizing(EXPORTED_COLUMNS);
});

it('exports a non-scalar plain column from a product anonymiser as null', function (): void {
    $anonymiser = Mockery::mock(AuditAnonymiserContract::class);
    $anonymiser->shouldReceive('ownedRowsForExport')->once()->andReturn([[
        'public_id' => EXPORT_PUBLIC_ID,
        'subject_type' => 'user',
        'subject_id' => EXPORT_USER_KEY,
        'causer_type' => 'user',
        'causer_id' => EXPORT_USER_KEY,
        'description' => ['nested' => 'not a cell'],
        'schema_version' => 1,
        'created_at' => '2026-11-30 09:00:00',
    ]]);
    app()->instance(AuditAnonymiserContract::class, $anonymiser);

    $row = materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID)['activity_log']['rows'][0];

    expect($row['scope'])->toBe('own')
        ->and($row['description'])->toBeNull()
        ->and($row['causer_id'])->toBe(EXPORT_USER_KEY);
});

it('X15: redacts JSON columns supplied as arrays by a product anonymiser', function (): void {
    $anonymiser = Mockery::mock(AuditAnonymiserContract::class);
    $anonymiser->shouldReceive('ownedRowsForExport')->once()->andReturn([[
        'public_id' => EXPORT_PUBLIC_ID,
        'subject_type' => 'user',
        'subject_id' => EXPORT_USER_KEY,
        'causer_type' => 'user',
        'causer_id' => EXPORT_USER_KEY,
        'schema_version' => 1,
        'properties' => ['webhook_secret' => 'user-secret', 'token_hash' => 'digest'],
        'attribute_changes' => ['old' => ['password' => 'plain']],
        'created_at' => '2026-11-30 09:00:00',
    ]]);
    app()->instance(AuditAnonymiserContract::class, $anonymiser);

    $row = materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID)['activity_log']['rows'][0];

    expect($row['scope'])->toBe('own')
        ->and($row['basis'])->toBe('provided')
        ->and(json_decode((string) $row['properties'], true, 512, JSON_THROW_ON_ERROR))
        ->toEqualCanonicalizing(['webhook_secret' => ['value' => null, 'secret' => true]])
        ->and(json_decode((string) $row['attribute_changes'], true, 512, JSON_THROW_ON_ERROR))
        ->toEqualCanonicalizing(['old' => ['password' => ['value' => null, 'secret' => true]]]);
});

it('X16: exports a row the person caused with no other subject in full, as erasure scrubs it', function (array $subjectMorph): void {
    $row = seedExporterRow([
        ...$subjectMorph,
        'description' => 'Ada signed in',
        'properties' => json_encode(['ip' => '203.0.113.7', 'user_agent' => 'AdaBrowser/1.0'], JSON_THROW_ON_ERROR),
    ]);

    $exported = collect(materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID)['activity_log']['rows'])
        ->firstWhere('public_id', $row['public_id']);

    expect($exported['scope'])->toBe('own')
        ->and($exported['basis'])->toBe('provided')
        ->and(array_keys($exported))->toEqualCanonicalizing(EXPORTED_COLUMNS)
        ->and($exported['description'])->toBe('Ada signed in')
        ->and($exported['causer_id'])->toBe(EXPORT_USER_KEY)
        ->and(json_decode((string) $exported['properties'], true, 512, JSON_THROW_ON_ERROR))
        ->toEqualCanonicalizing(['ip' => '203.0.113.7', 'user_agent' => 'AdaBrowser/1.0']);
})->with([
    'no subject' => [['subject_type' => null, 'subject_id' => null]],
    'legacy subject type without an id' => [['subject_type' => 'user', 'subject_id' => null]],
]);

it('X17: exports a row the person caused through their API key about somebody else as a reference only', function (): void {
    $row = seedExporterRow([
        'description' => 'Bob Lovelace updated',
        'event' => 'updated',
        'subject_type' => 'user',
        'subject_id' => '990000',
        'causer_type' => 'document',
        'causer_id' => 'other',
        'attribute_changes' => json_encode(['attributes' => ['name' => 'Bob Lovelace', 'email' => 'bob@example.com']], JSON_THROW_ON_ERROR),
        'properties' => json_encode(['api_key_id' => EXPORT_CREDENTIAL_ID], JSON_THROW_ON_ERROR),
    ]);

    $export = materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID, [EXPORT_CREDENTIAL_ID]);
    $exported = collect($export['activity_log']['rows'])->firstWhere('public_id', $row['public_id']);
    $json = json_encode($export, JSON_THROW_ON_ERROR);

    expect($exported['scope'])->toBe('reference')
        ->and(array_keys($exported))->toEqualCanonicalizing(REFERENCED_COLUMNS)
        ->and($json)->not->toContain('Bob Lovelace')
        ->and($json)->not->toContain('bob@example.com')
        ->and($json)->not->toContain('990000');
});

it('X18: removes another actor’s request context and causer id from a row about the person', function (array $causerMorph): void {
    $row = seedExporterRow([
        ...$causerMorph,
        'description' => 'Bob updated Ada',
        'event' => 'updated',
        'properties' => json_encode([
            'ip' => '198.51.100.9',
            'IP_Address' => '198.51.100.10',
            'user_agent' => 'BobBrowser/2.0',
            'actor_kind' => 'api_key',
            'api_key_id' => 'c3f4b9e1-4f2f-4c4e-b8fb-8c9d8e06f9b0',
            'api_key_prefix' => 'bobkey',
            'api_key_created_by' => 'd4a5c0f2-5a3b-4d5f-9a0c-9daef17a0ac1',
            'oauth_client_id' => 'e5b6d1a3-6b4c-4e6a-8b1d-0ebf0281bd12',
            'impersonator_id' => 'f6c7e2b4-7c5d-4f7b-9c2e-1fc01392ce23',
            'name' => 'Ada Lovelace',
            '7' => 'numeric key',
        ], JSON_THROW_ON_ERROR),
    ]);

    $exported = collect(materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID)['activity_log']['rows'])
        ->firstWhere('public_id', $row['public_id']);

    expect($exported['scope'])->toBe('own')
        ->and($exported['basis'])->toBe('observed')
        ->and($exported['description'])->toBe('Bob updated Ada')
        ->and($exported['causer_type'])->toBe($causerMorph['causer_type'])
        ->and($exported['causer_id'])->toBeNull()
        ->and(json_decode((string) $exported['properties'], true, 512, JSON_THROW_ON_ERROR))
        ->toEqualCanonicalizing(['actor_kind' => 'api_key', 'name' => 'Ada Lovelace', 7 => 'numeric key']);
})->with([
    'another user' => [['causer_type' => 'user', 'causer_id' => '990000']],
    'no causer' => [['causer_type' => null, 'causer_id' => null]],
]);

it('preserves foreign request context in erasure and withholds it in export', function (array $attribution, bool $isExported, bool $isScrubbed): void {
    $context = ['ip' => '203.0.113.9', 'IP_Address' => '203.0.113.10', 'user_agent' => 'Example 202 555 0123'];
    $row = seedExporterRow([
        'causer_type' => $attribution['causer_type'],
        'causer_id' => $attribution['causer_id'],
        'properties' => json_encode([...$context, ...($attribution['properties'] ?? []), 'name' => 'Ada'], JSON_THROW_ON_ERROR),
    ]);

    $exported = materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID, [EXPORT_CREDENTIAL_ID])['activity_log']['rows'][0];
    app(AuditEraser::class)->erase(EXPORT_USER_KEY, EXPORT_PUBLIC_ID, AuditEraser::ANONYMISE, [EXPORT_CREDENTIAL_ID], ['Example']);
    $stored = DB::table('activity_log')->where('public_id', $row['public_id'])->sole();
    $exportedProperties = json_decode((string) $exported['properties'], true, flags: JSON_THROW_ON_ERROR);
    $storedProperties = json_decode($stored->properties, true, flags: JSON_THROW_ON_ERROR);

    expect(array_intersect_key($exportedProperties, $context))->toEqual($isExported ? $context : [])
        ->and(array_intersect_key($storedProperties, $context))->toEqual($isScrubbed ? array_fill_keys(array_keys($context), 'erased') : $context)
        ->and($storedProperties['name'])->toBe('erased');
})->with([
    'other causer' => [['causer_type' => 'user', 'causer_id' => '990000'], false, false],
    'no causer' => [['causer_type' => null, 'causer_id' => null], false, true],
    'person caused the row' => [['causer_type' => 'user', 'causer_id' => EXPORT_USER_KEY], true, true],
    'person holds the credential' => [['causer_type' => 'user', 'causer_id' => '990000', 'properties' => ['api_key_id' => EXPORT_CREDENTIAL_ID]], true, true],
]);

it('X19: applies the shared ownership rule to rows a product anonymiser returns', function (): void {
    $anonymiser = Mockery::mock(AuditAnonymiserContract::class);
    $anonymiser->shouldReceive('ownedRowsForExport')->once()->andReturn([
        [
            'public_id' => '0b0e9a52-8b8c-4c1e-9d4e-2a9f3c4d5e61',
            'subject_type' => null,
            'causer_type' => 'document',
            'causer_id' => 'other',
            'description' => 'Ada used her key',
            'properties' => ['api_key_id' => EXPORT_CREDENTIAL_ID, 'ip' => '203.0.113.7'],
            'schema_version' => 1,
        ],
        [
            'public_id' => '1c1fab63-9c9d-4d2f-8e5f-3bad4d5e6f72',
            'subject_type' => 'user',
            'subject_id' => '990000',
            'causer_type' => 'user',
            'causer_id' => '990000',
            'description' => 'Bob Lovelace signed in',
            'properties' => 7,
            'schema_version' => 1,
        ],
    ]);
    app()->instance(AuditAnonymiserContract::class, $anonymiser);

    $rows = collect(materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID, [EXPORT_CREDENTIAL_ID])['activity_log']['rows'])
        ->keyBy('public_id');
    $credentialRow = $rows['0b0e9a52-8b8c-4c1e-9d4e-2a9f3c4d5e61'];
    $unrelatedRow = $rows['1c1fab63-9c9d-4d2f-8e5f-3bad4d5e6f72'];

    expect($credentialRow['scope'])->toBe('own')
        ->and($credentialRow['causer_id'])->toBe('other')
        ->and(json_decode((string) $credentialRow['properties'], true, 512, JSON_THROW_ON_ERROR))
        ->toMatchArray(['ip' => '203.0.113.7'])
        ->and($unrelatedRow['scope'])->toBe('reference')
        ->and($unrelatedRow['basis'])->toBe('observed')
        ->and(array_keys($unrelatedRow))->toEqualCanonicalizing(REFERENCED_COLUMNS);
});

it('X20: finds rows by the person’s acting or owning principal and shows those columns only when the person acted', function (): void {
    $agentPrincipal = '0193a3b0-7c1d-7000-8000-00000000a6e7';
    $otherAgent = '0193a3b0-7c1d-7000-8000-0000000000b0';
    $otherOwner = '0193a3b0-7c1d-7000-8000-0000000000b1';
    $actedThroughAgent = seedExporterRow([
        'subject_type' => null, 'subject_id' => null, 'causer_type' => null, 'causer_id' => null,
        'actor_principal_public_id' => $agentPrincipal,
        'retain_until' => '2027-01-01 00:00:00',
    ]);
    $actedForThePerson = seedExporterRow([
        'subject_type' => null, 'subject_id' => null, 'causer_type' => null, 'causer_id' => null,
        'actor_principal_public_id' => $otherAgent, 'owner_principal_public_id' => EXPORT_PUBLIC_ID,
    ]);
    $actedForThePersonOnSomebodyElse = seedExporterRow([
        'subject_type' => 'user', 'subject_id' => '990000', 'causer_type' => null, 'causer_id' => null,
        'actor_principal_public_id' => $otherAgent, 'owner_principal_public_id' => EXPORT_PUBLIC_ID,
    ]);
    $aboutThePersonByAnotherAgent = seedExporterRow([
        'causer_type' => null, 'causer_id' => null,
        'actor_principal_public_id' => $otherAgent, 'owner_principal_public_id' => $otherOwner,
    ]);

    $rows = collect(materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID, [$agentPrincipal])['activity_log']['rows'])
        ->keyBy('public_id');

    expect($rows)->toHaveCount(4)
        ->and($rows[$actedThroughAgent['public_id']])->toMatchArray([
            'scope' => 'own',
            'basis' => 'provided',
            'actor_principal_public_id' => $agentPrincipal,
            'owner_principal_public_id' => null,
            'retain_until' => '2027-01-01T00:00:00Z',
        ])
        ->and($rows[$actedForThePerson['public_id']])->toMatchArray([
            'scope' => 'own',
            'basis' => 'provided',
            'actor_principal_public_id' => $otherAgent,
            'owner_principal_public_id' => EXPORT_PUBLIC_ID,
        ])
        ->and($rows[$actedForThePersonOnSomebodyElse['public_id']]['scope'])->toBe('reference')
        ->and($rows[$actedForThePersonOnSomebodyElse['public_id']]['basis'])->toBe('provided')
        ->and(array_keys($rows[$actedForThePersonOnSomebodyElse['public_id']]))->toEqualCanonicalizing(REFERENCED_COLUMNS)
        ->and($rows[$aboutThePersonByAnotherAgent['public_id']])->toMatchArray([
            'scope' => 'own',
            'basis' => 'observed',
            'actor_principal_public_id' => null,
            'owner_principal_public_id' => null,
        ]);
});

it('X21: never gives one owner the rows a shared agent did for another owner', function (): void {
    $sharedAgent = '0193a3b0-7c1d-7000-8000-00000000a6e7';
    $otherOwner = '0193a3b0-7c1d-7000-8000-0000000000b1';
    seedExporterRow([
        'subject_type' => null, 'subject_id' => null, 'causer_type' => 'user', 'causer_id' => '990000',
        'actor_principal_public_id' => $sharedAgent, 'owner_principal_public_id' => $otherOwner,
        'description' => 'Bob asked the agent',
        'properties' => json_encode(['email' => 'bob@example.com'], JSON_THROW_ON_ERROR),
    ]);

    expect(materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID, [$sharedAgent])['activity_log']['rows'])->toBe([]);
});

it('X9: rejects invalid schema versions without exposing their stored value', function (mixed $version): void {
    $anonymiser = Mockery::mock(AuditAnonymiserContract::class);
    $anonymiser->shouldReceive('ownedRowsForExport')->once()->andReturn([[
        'public_id' => EXPORT_PUBLIC_ID,
        'subject_type' => 'user',
        'subject_id' => EXPORT_USER_KEY,
        'schema_version' => $version,
    ]]);
    app()->instance(AuditAnonymiserContract::class, $anonymiser);

    expect(fn () => materialisedAuditExport(EXPORT_USER_KEY, EXPORT_PUBLIC_ID))
        ->toThrow(AuditExportException::class, 'The audit export encountered an invalid schema_version.');
})->with(['bad string' => ['private-value'], 'negative' => [-1], 'boolean' => [true], 'null' => [null]]);
