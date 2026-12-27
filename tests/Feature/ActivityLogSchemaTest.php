<?php

declare(strict_types=1);

use Illuminate\Database\MySqlConnection;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Spatie\Activitylog\Support\ActivityBuffer;

/*
 * The activity_log table, final for 1.0, on every engine the fleet
 * supports. The migration is loaded by the provider (audit.migrations.load).
 */

uses(DatabaseMigrations::class);

/**
 * @return array<string, array<string, mixed>>
 */
function activityLogColumns(): array
{
    return collect(Schema::getColumns('activity_log'))->keyBy('name')->all();
}

/**
 * @return array<string, array<string, mixed>>
 */
function activityLogIndexes(): array
{
    return collect(Schema::getIndexes('activity_log'))->keyBy('name')->all();
}

it('has exactly the package columns', function (): void {
    expect(array_keys(activityLogColumns()))->toEqualCanonicalizing([
        'id',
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
        'personal_digest',
        'personal_salt',
        'batch_uuid',
        'retain_until',
        'retention_digest',
        'anonymised_at',
        'created_at',
        'updated_at',
        'chain_position',
        'chain_partition',
        'previous_created_at',
        'is_erasure_record',
        'subject_morph_uuid',
        'causer_morph_uuid',
        'api_key_id',
        'api_key_created_by',
    ]);
});

it('keeps the identifying and server-owned fields required', function (): void {
    $notNullable = collect(activityLogColumns())
        ->reject(fn (array $column): bool => $column['nullable'])
        ->keys()
        ->all();

    expect($notNullable)->toEqualCanonicalizing(['id', 'public_id', 'description', 'schema_version', 'created_at', 'is_erasure_record']);
});

it('stores morph ids as strings of 64 characters for bigint, uuid and ulid keys', function (): void {
    $columns = activityLogColumns();

    foreach (['subject_id', 'causer_id'] as $columnName) {
        expect($columns[$columnName]['type_name'])->toBeIn(['varchar', 'character varying', 'text'])
            ->and($columns[$columnName]['type'])->toContain('64');
    }

    // http-basics accepts request ids of up to 128 characters.
    expect($columns['request_id']['type'])->toContain('128');

    // W3C Trace Context trace id, as http-basics idempotency_records.trace_id;
    // Tagged hashes (`sha256:v1:<hex>`) for the reserved hash chain (issue #34),
    // and an organisation-sized chain key.
    expect($columns['trace_id']['type'])->toContain('32')
        ->and($columns['content_hash']['type'])->toContain('255')
        ->and($columns['previous_hash']['type'])->toContain('255')
        ->and($columns['chain_key']['type'])->toContain('64');
})->skip(fn (): bool => DB::getDriverName() === 'sqlite', 'SQLite has no varchar length');

it('compares case-exact identifiers byte for byte on every engine', function (): void {
    $columns = activityLogColumns();
    $connection = DB::connection();

    if ($connection instanceof MySqlConnection) {
        $binaryCollation = $connection->isMaria() ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin';

        foreach (['subject_type', 'subject_id', 'causer_type', 'causer_id', 'request_id', 'trace_id', 'content_hash', 'previous_hash', 'chain_key'] as $columnName) {
            expect($columns[$columnName]['collation'])->toBe($binaryCollation);
        }
    }

    DB::table('activity_log')->insert([
        'public_id' => (string) Str::uuid7(),
        'description' => 'case exact',
        'subject_type' => 'User',
        'subject_id' => 'Ada',
        'causer_type' => 'user',
        'causer_id' => 'Ada ',
        'created_at' => now('UTC'),
    ]);

    expect(DB::table('activity_log')->where('subject_type', 'User')->where('subject_id', 'Ada')->count())->toBe(1)
        ->and(DB::table('activity_log')->where('subject_type', 'user')->count())->toBe(0)
        ->and(DB::table('activity_log')->where('causer_id', 'Ada')->count())->toBe(0);
});

it('defaults schema_version to 1', function (): void {
    expect((string) activityLogColumns()['schema_version']['default'])->toContain('1');

    DB::table('activity_log')->insert([
        'public_id' => (string) Str::uuid7(),
        'description' => 'inserted without a version',
        'created_at' => now('UTC'),
    ]);

    expect(DB::table('activity_log')->value('schema_version'))->toEqual(1);
});

it('types organisation_id and public_id as uuid so they join a uuid organisation key', function (): void {
    $columns = activityLogColumns();

    expect($columns['organisation_id']['type_name'])->toBe('uuid')
        ->and($columns['public_id']['type_name'])->toBe('uuid')
        ->and($columns['actor_principal_public_id']['type_name'])->toBe('uuid')
        ->and($columns['owner_principal_public_id']['type_name'])->toBe('uuid');

    Schema::create('organisations', function (Blueprint $table): void {
        $table->uuid('id')->primary();
    });

    $organisationId = (string) Str::uuid7();
    DB::table('organisations')->insert(['id' => $organisationId]);
    DB::table('activity_log')->insert([
        'public_id' => (string) Str::uuid7(),
        'description' => 'joined',
        'organisation_id' => $organisationId,
        'created_at' => now('UTC'),
    ]);

    $joinedCount = DB::table('activity_log')
        ->join('organisations', 'organisations.id', '=', 'activity_log.organisation_id')
        ->count();

    expect($joinedCount)->toBe(1);

    Schema::drop('organisations');
})->skip(fn (): bool => DB::getDriverName() !== 'pgsql', 'only PostgreSQL has a native uuid type');

it('has the package indexes', function (): void {
    $indexes = activityLogIndexes();

    $columnsByIndex = collect($indexes)
        ->reject(fn (array $index): bool => $index['primary'])
        ->map(fn (array $index): array => $index['columns'])
        ->values()
        ->all();

    expect($columnsByIndex)->toEqualCanonicalizing([
        ['public_id'],
        ['event'],
        ['subject_type', 'subject_id'],
        ['causer_type', 'causer_id'],
        ['organisation_id', 'created_at'],
        ['log_name', 'created_at'],
        ['request_id'],
        ['trace_id'],
        ['content_hash'],
        ['previous_hash'],
        ['chain_key', 'id'],
        ['batch_uuid'],
        ['actor_principal_public_id'],
        ['owner_principal_public_id'],
        ['retain_until'],
        ['anonymised_at'],
        ['chain_partition', 'chain_position'],
        ['is_erasure_record'],
        ['subject_morph_uuid'],
        ['causer_morph_uuid'],
        ['api_key_id'],
        ['api_key_created_by'],
        ['schema_version', 'id'],
        ['created_at'],
    ]);

    // The tenant page (organisation, newest first), the two purge passes
    // (log name, created_at), the hash chain and batch lookups read these;
    // the names are stable for 1.0.
    expect($indexes)->toHaveKeys([
        'activity_log_subject',
        'activity_log_causer',
        'activity_log_organisation_created_at',
        'activity_log_log_name_created_at',
        'activity_log_content_hash_index',
        'activity_log_previous_hash_index',
        'activity_log_batch_uuid_index',
        'activity_log_chain_key_id',
        'activity_log_actor_principal_public_id_index',
        'activity_log_owner_principal_public_id_index',
        'activity_log_retain_until_index',
    ])
        ->and($indexes['activity_log_organisation_created_at']['columns'])->toBe(['organisation_id', 'created_at'])
        ->and($indexes['activity_log_log_name_created_at']['columns'])->toBe(['log_name', 'created_at'])
        ->and($indexes['activity_log_content_hash_index']['columns'])->toBe(['content_hash'])
        ->and($indexes['activity_log_previous_hash_index']['columns'])->toBe(['previous_hash'])
        ->and($indexes['activity_log_batch_uuid_index']['columns'])->toBe(['batch_uuid'])
        ->and($indexes['activity_log_chain_key_id']['columns'])->toBe(['chain_key', 'id']);

    $uniqueIndexes = collect($indexes)
        ->filter(fn (array $index): bool => $index['unique'] && ! $index['primary'])
        ->map(fn (array $index): array => $index['columns'])
        ->values()
        ->all();

    expect($uniqueIndexes)->toEqualCanonicalizing([['public_id'], ['chain_partition', 'chain_position']]);
});

it('stores a request id of 128 characters', function (): void {
    DB::table('activity_log')->insert([
        'public_id' => (string) Str::uuid7(),
        'description' => 'long request id',
        'request_id' => str_repeat('r', 128),
        'created_at' => now('UTC'),
    ]);

    expect(DB::table('activity_log')->value('request_id'))->toBe(str_repeat('r', 128));
})->skip(fn (): bool => DB::getDriverName() === 'sqlite', 'SQLite has no varchar length');

it('leaves the reserved hash-chain and batch columns null on a logged row (issue #34)', function (): void {
    activity()->log('reserved columns stay empty in 0.x');

    expect((array) DB::table('activity_log')->first(['trace_id', 'content_hash', 'previous_hash', 'chain_key', 'batch_uuid', 'retain_until']))
        ->toBe(['trace_id' => null, 'content_hash' => null, 'previous_hash' => null, 'chain_key' => null, 'batch_uuid' => null, 'retain_until' => null]);
});

it('stores a tagged hash of 255 characters and a chain key of 64', function (): void {
    $taggedHash = 'sha512:v2:'.str_repeat('k', 116).':'.str_repeat('a', 128);
    DB::table('activity_log')->insert([
        'public_id' => (string) Str::uuid7(),
        'description' => 'long hash',
        'content_hash' => $taggedHash,
        'previous_hash' => $taggedHash,
        'chain_key' => str_repeat('k', 64),
        'created_at' => now('UTC'),
    ]);

    expect((array) DB::table('activity_log')->first(['content_hash', 'previous_hash', 'chain_key']))
        ->toBe(['content_hash' => $taggedHash, 'previous_hash' => $taggedHash, 'chain_key' => str_repeat('k', 64)]);
})->skip(fn (): bool => DB::getDriverName() === 'sqlite', 'SQLite has no varchar length');

it('refuses a duplicate public_id', function (): void {
    $publicId = (string) Str::uuid7();
    DB::table('activity_log')->insert(['public_id' => $publicId, 'description' => 'first', 'created_at' => now('UTC')]);

    expect(fn () => DB::table('activity_log')->insert(['public_id' => $publicId, 'description' => 'second', 'created_at' => now('UTC')]))
        ->toThrow(QueryException::class);
});

it('has no foreign keys, so activity morphs never cascade', function (): void {
    expect(Schema::getForeignKeys('activity_log'))->toBe([]);
});

it('stores every date as DATETIME, never a MySQL TIMESTAMP that ends in 2038', function (): void {
    $columns = activityLogColumns();

    $isMysql = in_array(DB::getDriverName(), ['mysql', 'mariadb'], true);

    // PostgreSQL calls its timezone-free DATETIME equivalent `timestamp`;
    // the 2038 limit is a MySQL TIMESTAMP problem, so only MySQL is checked.
    if ($isMysql) {
        foreach ($columns as $columnName => $column) {
            expect($column['type_name'])->not->toBe('timestamp');
        }
    }

    foreach (['created_at', 'updated_at', 'anonymised_at'] as $columnName) {
        if ($isMysql) {
            expect($columns[$columnName]['type_name'])->toBe('datetime');
        } elseif (DB::getDriverName() === 'pgsql') {
            expect($columns[$columnName]['type_name'])->toBe('timestamp');
        }
    }

    DB::table('activity_log')->insert([
        'public_id' => (string) Str::uuid7(),
        'description' => 'far future',
        'created_at' => '2040-06-01 12:00:00',
    ]);

    expect((string) DB::table('activity_log')->value('created_at'))->toStartWith('2040-06-01 12:00:00');
});

it('refuses an insert without created_at instead of taking the database session clock', function (): void {
    expect(fn () => DB::table('activity_log')->insert(['public_id' => (string) Str::uuid7(), 'description' => 'no timestamp']))
        ->toThrow(QueryException::class);
});

it('refuses to roll back over audit rows in production', function (): void {
    DB::table('activity_log')->insert(['public_id' => (string) Str::uuid7(), 'description' => 'evidence', 'created_at' => now('UTC')]);
    app()->detectEnvironment(fn (): string => 'production');

    $migration = require dirname(__DIR__, 2).'/database/migrations/2026_11_24_000000_create_activity_log_table.php';

    expect(fn () => $migration->down())
        ->toThrow(RuntimeException::class, 'activity_log has rows: rolling back its migration in production would delete audit evidence.')
        ->and(Schema::hasTable('activity_log'))->toBeTrue();

    DB::table('activity_log')->delete();
    $migration->down();

    expect(Schema::hasTable('activity_log'))->toBeFalse();

    app()->detectEnvironment(fn (): string => 'testing');
    $migration->up();
});

it('drops the table on rollback', function (): void {
    $this->artisan('migrate:rollback')->assertSuccessful();

    expect(Schema::hasTable('activity_log'))->toBeFalse();
});

it('enforces unique seal positions for organisation and instance chains', function (?string $chainKey): void {
    $position = [
        'description' => 'sealed position',
        'chain_key' => $chainKey,
        'chain_position' => 1,
        'created_at' => now('UTC'),
    ];
    DB::table('activity_log')->insert([...$position, 'public_id' => (string) Str::uuid7()]);

    expect(fn () => DB::table('activity_log')->insert([...$position, 'public_id' => (string) Str::uuid7()]))
        ->toThrow(QueryException::class);
})->with(['instance' => [null], 'organisation' => ['0193a3b0-7c1d-7000-8000-000000000001']]);

it('logs before the retention digest migration has run', function (bool $isBuffered): void {
    // A product migration dated between the package's create and column migrations logs on a fresh install.
    config()->set('activitylog.buffer.enabled', $isBuffered);
    Schema::table('activity_log', fn (Blueprint $table) => $table->dropColumn('retention_digest'));

    activity()->log('written before the column exists');
    app(ActivityBuffer::class)->flush();

    expect(DB::table('activity_log')->pluck('description')->all())->toBe(['written before the column exists']);
})->with(['direct' => false, 'buffered' => true]);
