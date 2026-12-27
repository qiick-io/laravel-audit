<?php

declare(strict_types=1);

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Cache\Lock;
use Illuminate\Contracts\Cache\LockProvider;
use Illuminate\Contracts\Cache\Store;
use Illuminate\Contracts\Redis\Factory as RedisFactory;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Audit\Audit;
use Qiick\Audit\Enums\AuditReadinessProblemEnum;
use Qiick\Audit\Exceptions\AuditWriteException;
use Qiick\Audit\Services\ActivityChainService;
use Qiick\Audit\Services\AuditReadinessService;

/*
 * F2: `audit:check` is the deploy step that proves the retention config, the
 * purge schedule and the activity_log table before traffic arrives, instead of
 * the first purge or the first logged write failing in production.
 */

uses(DatabaseMigrations::class);

it('passes on a migrated app with the package defaults', function (): void {
    $this->artisan('audit:check')
        ->expectsOutput('Audit configuration and table are ready.')
        ->assertExitCode(0);
});

it('checks readiness without scanning stored hashes in quick mode', function (): void {
    DB::table('activity_log')->insert([
        'public_id' => (string) Str::uuid7(),
        'description' => 'from a newer release',
        'content_hash' => 'unknown-hash-format',
        'created_at' => now('UTC'),
    ]);

    $this->artisan('audit:check', ['--quick' => true])
        ->expectsOutput('Audit configuration, table schema and retention lock are ready.')
        ->assertSuccessful();

    $ready = Audit::readiness();
    expect($ready->isReady)->toBeTrue()->and($ready->problems)->toBe([]);

    Schema::table('activity_log', fn (Blueprint $table) => $table->dropIndex('activity_log_request_id_index'));
    $this->artisan('audit:check', ['--quick' => true])->assertFailed();
    $failed = Audit::readiness();
    expect($failed->isReady)->toBeFalse()
        ->and($failed->problems)->toContain('The activity_log table has no index on (request_id).');
});

it('returns a typed failure when the audit database cannot be reached', function (): void {
    Exceptions::fake();
    $failure = new PDOException('Simulated audit database connection failure.');
    DB::extend('audit-unreachable', fn () => throw $failure);
    config()->set('database.connections.audit-unreachable', ['driver' => 'audit-unreachable']);
    $connection = config('database.default');
    config()->set('database.default', 'audit-unreachable');

    try {
        $result = Audit::readiness();
    } finally {
        config()->set('database.default', $connection);
    }

    expect($result->isReady)->toBeFalse()
        ->and($result->problems)->toBe(['The activity log schema is not ready. Check the audit database connection.'])
        ->and($result->codes)->toBe([AuditReadinessProblemEnum::DatabaseUnavailable]);
    Exceptions::assertReported(fn (PDOException $reported): bool => $reported === $failure);
});

it('rejects a cache store without shared retention locks', function (string $driver, string $reason): void {
    config()->set('cache.default', 'audit-test-store');
    config()->set('cache.stores.audit-test-store', ['driver' => $driver]);

    $this->artisan('audit:check')
        ->expectsOutputToContain("{$reason}. Set cache.default")
        ->assertFailed();
})->with([
    'null' => ['null', 'does not hold locks'],
    'array' => ['array', 'only within one process'],
    'no lock method' => ['apc', 'does not provide a lock() method'],
]);

it('reports an unreachable retention lock backend', function (): void {
    Exceptions::fake();
    config()->set('cache.default', 'audit-test-redis');
    config()->set('cache.stores.audit-test-redis', [
        'driver' => 'redis',
        'connection' => 'audit-test-locks',
    ]);
    $failure = new RuntimeException('Simulated Redis connection failure.');
    $redis = Mockery::mock(RedisFactory::class);
    $redis->shouldReceive('connection')->once()->with('audit-test-locks')
        ->andThrow($failure);
    $this->app->instance('redis', $redis);

    $this->artisan('audit:check')
        ->expectsOutput('The audit retention lock store is not ready. Check the backend connection and cache.default (usually CACHE_STORE).')
        ->doesntExpectOutputToContain('Simulated Redis connection failure.')
        ->assertFailed();

    Exceptions::assertReported(fn (RuntimeException $reported): bool => $reported === $failure);
});

it('requires the database cache lock table and releases the check lock', function (): void {
    Exceptions::fake();
    config()->set('cache.default', 'audit-test-database');
    config()->set('cache.stores.audit-test-database', [
        'driver' => 'database',
        'table' => 'audit_test_cache',
        'lock_table' => 'audit_test_cache_locks',
        'lock_lottery' => [0, 100],
    ]);

    $this->artisan('audit:check')
        ->expectsOutputToContain('The audit retention lock store is not ready.')
        ->assertFailed();

    Exceptions::assertReported(fn (QueryException $failure): bool => str_contains($failure->getSql(), 'audit_test_cache_locks'));

    Schema::create('audit_test_cache_locks', function (Blueprint $table): void {
        $table->string('key')->primary();
        $table->string('owner');
        $table->integer('expiration');
    });

    try {
        $this->artisan('audit:check')->assertSuccessful();
        $this->assertDatabaseCount('audit_test_cache_locks', 0);
    } finally {
        Schema::drop('audit_test_cache_locks');
    }
});

it('fails when the retention lock probe cannot acquire or release its lock', function (bool $isAcquired): void {
    Exceptions::fake();
    $lock = Mockery::mock(Lock::class);
    $lock->shouldReceive('get')->once()->andReturn($isAcquired);
    $lock->shouldReceive('release')->times($isAcquired ? 1 : 0)->andReturnFalse();
    $store = Mockery::mock(Store::class, LockProvider::class);
    $store->shouldReceive('lock')->once()->with(Mockery::type('string'), 10)->andReturn($lock);
    Cache::extend('audit-test-lock-probe', fn () => Cache::repository($store));
    config()->set('cache.stores.audit-test-lock-probe', ['driver' => 'audit-test-lock-probe']);
    config()->set('cache.default', 'audit-test-lock-probe');

    $this->artisan('audit:check')
        ->expectsOutputToContain('The audit retention lock store is not ready.')
        ->assertFailed();
})->with([
    'cannot acquire' => false,
    'cannot release' => true,
]);

it('fails when the security floor is shorter than the general one', function (): void {
    config()->set('audit.retention_days', 800);

    $this->artisan('audit:check')
        ->expectsOutput('audit.security_retention_days must be an integer between 800 and 365000 days.')
        ->assertExitCode(1);
});

it('fails when the scheduled purge time is not HH:MM', function (): void {
    config()->set('audit.prune.time', '3am');
    $this->app->forgetInstance(Schedule::class);

    $this->artisan('audit:check')
        ->expectsOutput('audit.prune.time must be a time of day as HH:MM.')
        ->assertExitCode(1);
});

it('fails when the activity_log table is missing', function (): void {
    Schema::drop('activity_log');

    $this->artisan('audit:check')
        ->expectsOutput('The activity_log table is missing or lacks the columns id, public_id, log_name, description, event, subject_type, subject_id, causer_type, causer_id, actor_principal_public_id, owner_principal_public_id, organisation_id, attribute_changes, properties, schema_version, request_id, trace_id, content_hash, previous_hash, chain_key, personal_digest, personal_salt, batch_uuid, retain_until, anonymised_at, created_at, updated_at, chain_position, chain_partition, previous_created_at, is_erasure_record, subject_morph_uuid, causer_morph_uuid, api_key_id, api_key_created_by.')
        ->expectsOutputToContain('UPGRADING.md#from-010-beta2-to-100-rc1')
        ->assertExitCode(1);
});

it('requires the chain evidence table before running audit maintenance', function (): void {
    Schema::drop('audit_chain_evidence');

    $this->artisan('audit:check --quick')
        ->expectsOutputToContain('The audit_chain_evidence table is missing or incomplete.')
        ->assertFailed();
})->group('schema-validation');

it('requires the retention digest and evidence payload columns on an adopted schema', function (string $tableName, string $column): void {
    Schema::table($tableName, fn (Blueprint $table) => $table->dropColumn($column));

    $this->artisan('audit:check --quick')
        ->expectsOutputToContain('The audit_chain_evidence table is missing or incomplete.')
        ->assertFailed();
})->with([
    ['activity_log', 'retention_digest'],
    ['audit_chain_evidence', 'last_position'],
    ['audit_chain_evidence', 'previous_hash'],
    ['audit_chain_evidence', 'content_hash'],
    ['audit_chain_evidence', 'created_at'],
    ['audit_chain_evidence', 'kind'],
    ['audit_chain_evidence', 'holds_digest'],
    ['audit_chain_evidence', 'digest'],
])->group('schema-validation');

it('fails when a configured morph column does not exist', function (): void {
    config()->set('audit.columns.subject_id', 'subject_ref');

    $this->artisan('audit:check')
        ->expectsOutput('The activity_log table is missing or lacks the columns id, public_id, log_name, description, event, subject_type, subject_ref, causer_type, causer_id, actor_principal_public_id, owner_principal_public_id, organisation_id, attribute_changes, properties, schema_version, request_id, trace_id, content_hash, previous_hash, chain_key, personal_digest, personal_salt, batch_uuid, retain_until, anonymised_at, created_at, updated_at, chain_position, chain_partition, previous_created_at, is_erasure_record, subject_morph_uuid, causer_morph_uuid, api_key_id, api_key_created_by.')
        ->assertExitCode(1);
});

it('fails when a column the first write needs is missing', function (): void {
    Schema::drop('activity_log');
    Schema::create('activity_log', function (Blueprint $table): void {
        $table->id();
        $table->uuid('public_id');
        $table->uuid('organisation_id')->nullable();
        $table->string('subject_id', 64)->nullable();
        $table->string('causer_id', 64)->nullable();
    });

    $this->artisan('audit:check')->assertExitCode(1);
});

it('rejects invalid purge config when the product schedules the purge itself', function (): void {
    config()->set('audit.prune.schedule', false);
    config()->set('audit.prune.time', '3am');
    $this->app->forgetInstance(Schedule::class);

    $this->artisan('audit:check')
        ->expectsOutput('audit.prune.time must be a time of day as HH:MM.')
        ->assertExitCode(1);
});

/**
 * The adopted-table case (externa 1.x, audit.migrations.load false): the
 * package table, then one change the product's own migration got wrong.
 */
function adoptedActivityLog(Closure $change): void
{
    Schema::table('activity_log', $change);
}

it('rejects a configured integer morph column on an adopted table', function (string $morphName): void {
    $morphColumn = "{$morphName}_ref";
    config()->set("audit.columns.{$morphName}_id", $morphColumn);

    adoptedActivityLog(function (Blueprint $table) use ($morphName, $morphColumn): void {
        $table->unsignedBigInteger($morphColumn)->nullable();
        $table->index(["{$morphName}_type", $morphColumn]);
    });

    $this->artisan('audit:check')
        ->expectsOutputToContain("morph ID {$morphColumn} must use a string column of at least 64 characters")
        ->assertExitCode(1);
})->with(['subject', 'causer']);

it('fails when an adopted table lacks a chain column the first write fills', function (): void {
    adoptedActivityLog(function (Blueprint $table): void {
        $table->dropIndex('activity_log_chain_key_id');
        $table->dropUnique('activity_log_chain_position_unique');
    });
    adoptedActivityLog(fn (Blueprint $table) => $table->dropColumn('chain_partition'));
    adoptedActivityLog(function (Blueprint $table): void {
        $table->dropColumn('chain_key');
    });

    $this->artisan('audit:check')->assertExitCode(1);

    // The write audit:check now refuses to deploy would have failed:
    expect(fn () => activity()->log('first write'))->toThrow(AuditWriteException::class);
});

it('fails when an index the package queries by is missing', function (string $index, string $message): void {
    adoptedActivityLog(fn (Blueprint $table) => $table->dropIndex($index));

    $this->artisan('audit:check')
        ->expectsOutput("The activity_log table has no index on ({$message}).")
        ->expectsOutputToContain('UPGRADING.md#from-010-beta2-to-100-rc1')
        ->assertExitCode(1);
})->with([
    ['activity_log_chain_key_id', 'chain_key, id'],
    ['activity_log_retain_until_index', 'retain_until'],
    ['activity_log_actor_principal_public_id_index', 'actor_principal_public_id'],
    ['activity_log_owner_principal_public_id_index', 'owner_principal_public_id'],
    ['activity_log_organisation_created_at', 'organisation_id, created_at'],
    ['activity_log_subject', 'subject_type, subject_id'],
    ['activity_log_causer', 'causer_type, causer_id'],
    ['activity_log_log_name_created_at', 'log_name, created_at'],
    ['activity_log_created_at_index', 'created_at'],
    ['activity_log_request_id_index', 'request_id'],
    ['activity_log_content_hash_index', 'content_hash'],
    ['activity_log_previous_hash_index', 'previous_hash'],
    ['activity_log_anonymised_at_index', 'anonymised_at'],
    ['activity_log_api_key_id_index', 'api_key_id'],
    ['activity_log_api_key_created_by_index', 'api_key_created_by'],
    ['activity_log_subject_morph_uuid_index', 'subject_morph_uuid'],
    ['activity_log_causer_morph_uuid_index', 'causer_morph_uuid'],
    ['activity_log_schema_version_id', 'schema_version, id'],
    ['activity_log_is_erasure_record_index', 'is_erasure_record'],
])->group('schema-validation');

it('accepts an index that leads with the required columns and adds more', function (): void {
    adoptedActivityLog(fn (Blueprint $table) => $table->dropIndex('activity_log_request_id_index'));
    adoptedActivityLog(fn (Blueprint $table) => $table->index(['request_id', 'id'], 'activity_log_request_id_id'));

    $this->artisan('audit:check')->expectsOutput('Audit configuration and table are ready.')->assertExitCode(0);
});

it('fails when public_id is indexed but not unique', function (): void {
    adoptedActivityLog(fn (Blueprint $table) => $table->dropUnique('activity_log_public_id_unique'));
    adoptedActivityLog(fn (Blueprint $table) => $table->index('public_id'));

    $this->artisan('audit:check')
        ->expectsOutput('The activity_log table has no unique index on (public_id).')
        ->assertExitCode(1);
});

/**
 * Re-declares an adopted column with a raw type, which SQLite keeps verbatim
 * (Blueprint declares no length there), and restores its indexes.
 */
function retypeActivityColumn(string $column, string $type): void
{
    if ($column === 'chain_key') {
        adoptedActivityLog(fn (Blueprint $table) => $table->dropUnique('activity_log_chain_position_unique'));
        adoptedActivityLog(fn (Blueprint $table) => $table->dropColumn('chain_partition'));
    }

    $indexes = array_filter(Schema::getIndexes('activity_log'), fn (array $index): bool => in_array($column, $index['columns'], true));
    adoptedActivityLog(function (Blueprint $table) use ($indexes): void {
        foreach ($indexes as $index) {
            $table->dropIndex($index['name']);
        }
    });
    adoptedActivityLog(fn (Blueprint $table) => $table->dropColumn($column));
    DB::statement("ALTER TABLE activity_log ADD {$column} {$type} NULL");
    adoptedActivityLog(function (Blueprint $table) use ($indexes): void {
        foreach ($indexes as $index) {
            $table->index($index['columns'], $index['name']);
        }
    });

    if ($column === 'chain_key') {
        adoptedActivityLog(function (Blueprint $table): void {
            $partition = $table->string('chain_partition', 64);
            if (DB::getDriverName() === 'sqlite') {
                $partition->virtualAs("coalesce(chain_key, '')");
            } else {
                $partition->storedAs("coalesce(chain_key, '')");
            }
            $table->unique(['chain_partition', 'chain_position'], 'activity_log_chain_position_unique');
        });
    }
}

it('fails when MySQL description is still TEXT', function (): void {
    if (! in_array(DB::getDriverName(), ['mysql', 'mariadb'], true)) {
        $this->markTestSkipped('MySQL TEXT is the only engine that truncates descriptions at 65,535 bytes.');
    }

    DB::statement('ALTER TABLE activity_log MODIFY description TEXT NOT NULL');

    expect(Artisan::call('audit:check'))->toBe(1)
        ->and(Artisan::output())->toContain('stores description in text, narrower than the MEDIUMTEXT the package writes on MySQL and MariaDB')
        ->toContain('2026_12_23_000000_widen_activity_log_description.php')->not->toContain('migrate:fresh');

    // The advice for a product that loads its own table.
    (require __DIR__.'/../../database/migrations/2026_12_23_000000_widen_activity_log_description.php')->up();

    expect(Artisan::call('audit:check'))->toBe(0);
})->group('schema-validation');

it('checks the description type only on MySQL and MariaDB', function (string $driver, string $type, bool $isReady): void {
    if (DB::getDriverName() !== 'sqlite') {
        $this->markTestSkipped('SQLite accepts every type name, so it can stand in for each engine.');
    }

    retypeActivityColumn('description', $type);
    $connection = DB::connection();
    (function () use ($driver): void {
        $this->config['driver'] = $driver;
    })->call($connection);

    $problem = "The activity_log table stores description in {$type}, narrower than the MEDIUMTEXT the package writes on MySQL and MariaDB.";

    $readiness = Audit::readiness();
    $advice = array_values(array_filter($readiness->problems, fn (string $line): bool => str_contains($line, '2026_12_23_000000_widen_activity_log_description.php')));

    expect(in_array($problem, $readiness->problems, true))->toBe(! $isReady)
        ->and($advice)->toHaveCount($isReady ? 0 : 1)
        ->and(array_filter($readiness->codes, fn (AuditReadinessProblemEnum $code): bool => $code === AuditReadinessProblemEnum::SchemaFixHint))->toHaveCount($isReady ? 0 : 1)
        ->and($readiness->codes)->toHaveCount(count($readiness->problems));
})->with([
    ['mysql', 'text', false], ['mariadb', 'text', false], ['mysql', 'mediumtext', true],
    ['mysql', 'longtext', true], ['sqlite', 'text', true],
])->group('schema-validation');

it('fails only when a column is narrower than the values the package writes', function (string $column, int $width): void {
    retypeActivityColumn($column, "varchar({$width})");
    $this->artisan('audit:check')->expectsOutput('Audit configuration and table are ready.')->assertExitCode(0);

    $narrower = $width - 1;
    retypeActivityColumn($column, "varchar({$narrower})");
    // The type reads as each driver names it (PostgreSQL: character varying).
    expect(Artisan::call('audit:check'))->toBe(1)
        ->and(Artisan::output())->toMatch("/The activity_log table stores {$column} in [a-z ]+\\({$narrower}\\), narrower than the {$width} characters the package writes\\./");
})->with([
    ['subject_id', 64], ['causer_id', 64], ['request_id', 128], ['trace_id', 32], ['content_hash', 255],
    ['previous_hash', 255], ['personal_digest', 255], ['chain_key', 64], ['personal_salt', 64],
    ['subject_morph_uuid', 36], ['causer_morph_uuid', 36], ['api_key_id', 36], ['api_key_created_by', 36],
]);

it('fails when a stored hash has a format this release does not know', function (string $column): void {
    DB::table('activity_log')->insert([
        'public_id' => (string) Str::uuid7(),
        'description' => 'from a newer release',
        $column => 'sha512:v1:'.str_repeat('a', 128),
        'created_at' => now('UTC'),
    ]);

    $this->artisan('audit:check')
        ->expectsOutput("The activity_log table holds a {$column} in a format this release does not know.")
        ->assertExitCode(1);
})->with(['content_hash', 'previous_hash', 'personal_digest']);

it('passes with sealed rows in the current format', function (): void {
    activity()->log('sealed');
    $this->travel(10)->minutes();
    app(ActivityChainService::class)->seal();

    $this->artisan('audit:check')->expectsOutput('Audit configuration and table are ready.')->assertExitCode(0);
});

it('requires a unique index for the chain position', function (): void {
    adoptedActivityLog(function (Blueprint $table): void {
        $table->dropUnique('activity_log_chain_position_unique');
    });
    adoptedActivityLog(function (Blueprint $table): void {
        $table->index(['chain_partition', 'chain_position'], 'activity_log_chain_position_index');
    });

    $this->artisan('audit:check')->expectsOutput('The activity_log table has no unique index on (chain_partition, chain_position).')->assertFailed();
});

it('requires the known hash tag and digest width', function (string $prefix): void {
    DB::table('activity_log')->insert([
        'public_id' => (string) Str::uuid7(),
        'description' => 'from a newer release',
        'content_hash' => $prefix.str_repeat('a', 64),
        'created_at' => now('UTC'),
    ]);

    $this->artisan('audit:check')->expectsOutput('The activity_log table holds a content_hash in a format this release does not know.')->assertFailed();
})->with(['sha256:v1:my-key:', 'SHA256:v1:']);

it('requires the partition key to be generated from the chain key', function (): void {
    adoptedActivityLog(fn (Blueprint $table) => $table->dropUnique('activity_log_chain_position_unique'));
    adoptedActivityLog(fn (Blueprint $table) => $table->dropColumn('chain_partition'));
    adoptedActivityLog(function (Blueprint $table): void {
        $table->string('chain_partition', 64)->nullable();
        $table->unique(['chain_partition', 'chain_position'], 'activity_log_chain_position_unique');
    });

    $this->artisan('audit:check')->expectsOutput('The activity_log table needs a generated chain_partition for unique seal positions.')->assertFailed();
});

it('requires integer seal positions so position ten sorts after position two', function (): void {
    adoptedActivityLog(fn (Blueprint $table) => $table->dropUnique('activity_log_chain_position_unique'));
    adoptedActivityLog(fn (Blueprint $table) => $table->dropColumn('chain_position'));
    adoptedActivityLog(function (Blueprint $table): void {
        $table->string('chain_position')->nullable();
        $table->unique(['chain_partition', 'chain_position'], 'activity_log_chain_position_unique');
    });

    $this->artisan('audit:check')->expectsOutput('The activity_log table needs a 64-bit integer chain_position.')->assertFailed();
});

it('requires the full width of the generated chain partition', function (int $width, bool $isValid): void {
    adoptedActivityLog(fn (Blueprint $table) => $table->dropUnique('activity_log_chain_position_unique'));
    adoptedActivityLog(fn (Blueprint $table) => $table->dropColumn('chain_partition'));
    $generation = DB::getDriverName() === 'sqlite' ? 'VIRTUAL' : 'STORED';
    // SQLite's Blueprint discards varchar widths. Keep the adopted type as declared.
    DB::statement("ALTER TABLE activity_log ADD chain_partition varchar({$width}) GENERATED ALWAYS AS (coalesce(chain_key, '')) {$generation}");
    adoptedActivityLog(fn (Blueprint $table) => $table->unique(['chain_partition', 'chain_position'], 'activity_log_chain_position_unique'));

    expect(Artisan::call('audit:check'))->toBe($isValid ? 0 : 1);

    if (! $isValid) {
        expect(Artisan::output())->toContain('narrower than the 64 characters');
    }
})->with([[64, true], [63, false]]);

it('reports an invalid dedicated signing key without echoing its value', function (): void {
    config()->set('audit.chain.key', 'invalid-key-material');

    $this->artisan('audit:check')
        ->expectsOutput('audit.chain.key must supply 32 key bytes.')
        ->doesntExpectOutputToContain('invalid-key-material')
        ->assertFailed();
});

it('gives every readiness problem a stable code beside its text', function (Closure $break, array $codes): void {
    Exceptions::fake();
    $break();
    $result = Audit::readiness();

    expect(array_map(fn (AuditReadinessProblemEnum $code): string => $code->value, $result->codes))->toBe($codes)
        ->and($result->problems)->toHaveCount(count($codes));
})->with([
    'ready' => [fn () => null, []],
    'configuration' => [fn () => config()->set('audit.prune.time', '3am'), ['invalid_configuration']],
    'unsafe lock store' => [fn () => config()->set('cache.default', 'array'), ['unsafe_lock_store']],
    'unreachable lock store' => [fn () => Cache::shouldReceive('getStore')->andThrow(new RuntimeException('Simulated failure.')), ['lock_store_unavailable']],
    'columns' => [fn () => Schema::drop('activity_log'), ['missing_columns', 'schema_fix_hint']],
    'column width and index' => [function (): void {
        retypeActivityColumn('request_id', 'varchar(127)');
        adoptedActivityLog(fn (Blueprint $table) => $table->dropIndex('activity_log_retain_until_index'));
    }, ['invalid_column', 'missing_index', 'schema_fix_hint']],
    'integer morph column' => [function (): void {
        config()->set('audit.columns.subject_id', 'subject_ref');
        adoptedActivityLog(fn (Blueprint $table) => $table->unsignedBigInteger('subject_ref')->nullable());
        adoptedActivityLog(fn (Blueprint $table) => $table->index(['subject_type', 'subject_ref']));
    }, ['invalid_column', 'schema_fix_hint']],
    'chain columns' => [function (): void {
        adoptedActivityLog(fn (Blueprint $table) => $table->dropUnique('activity_log_chain_position_unique'));
        adoptedActivityLog(fn (Blueprint $table) => $table->dropColumn(['chain_partition', 'chain_position']));
        adoptedActivityLog(function (Blueprint $table): void {
            $table->string('chain_partition', 64)->nullable();
            $table->string('chain_position')->nullable();
            $table->unique(['chain_partition', 'chain_position'], 'activity_log_chain_position_unique');
        });
    }, ['invalid_column', 'invalid_column', 'schema_fix_hint']],
]);

it('codes an unknown stored hash as a problem no migration solves', function (): void {
    DB::table('activity_log')->insert([
        'public_id' => (string) Str::uuid7(),
        'description' => 'from a newer release',
        'content_hash' => 'unknown-hash-format',
        'created_at' => now('UTC'),
    ]);

    $codes = app(AuditReadinessService::class)->check(config(), isQuick: false)->codes;

    expect($codes)->toBe([AuditReadinessProblemEnum::UnknownHashFormat, AuditReadinessProblemEnum::SchemaFixHint]);
});

it('separates the problems pending migrations may solve', function (): void {
    $schemaProblems = array_filter(AuditReadinessProblemEnum::cases(), fn (AuditReadinessProblemEnum $code): bool => $code->isSchemaProblem());

    expect(array_column($schemaProblems, 'value'))->toBe(['missing_columns', 'invalid_column', 'missing_index', 'schema_fix_hint']);
});
