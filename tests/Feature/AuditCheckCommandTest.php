<?php

declare(strict_types=1);

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Database\QueryException;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Audit\Services\ActivityChainService;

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

it('fails when the security floor is shorter than the general one', function (): void {
    config()->set('audit.security_retention_days', 30);

    $this->artisan('audit:check')
        ->expectsOutput('audit.security_retention_days must not be shorter than audit.retention_days.')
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
        ->expectsOutput('The activity_log table is missing or lacks the columns id, public_id, log_name, description, event, subject_type, subject_id, causer_type, causer_id, actor_principal_public_id, owner_principal_public_id, organisation_id, attribute_changes, properties, schema_version, request_id, trace_id, content_hash, previous_hash, chain_key, personal_digest, personal_salt, batch_uuid, retain_until, anonymised_at, created_at, updated_at.')
        ->assertExitCode(1);
});

it('fails when a configured morph column does not exist', function (): void {
    config()->set('audit.columns.subject_id', 'subject_ref');

    $this->artisan('audit:check')
        ->expectsOutput('The activity_log table is missing or lacks the columns id, public_id, log_name, description, event, subject_type, subject_ref, causer_type, causer_id, actor_principal_public_id, owner_principal_public_id, organisation_id, attribute_changes, properties, schema_version, request_id, trace_id, content_hash, previous_hash, chain_key, personal_digest, personal_salt, batch_uuid, retain_until, anonymised_at, created_at, updated_at.')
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

it('ignores the purge time when the product schedules the purge itself', function (): void {
    config()->set('audit.prune.schedule', false);
    config()->set('audit.prune.time', '3am');
    $this->app->forgetInstance(Schedule::class);

    $this->artisan('audit:check')->assertExitCode(0);
});

/**
 * The adopted-table case (externa 1.x, audit.migrations.load false): the
 * package table, then one change the product's own migration got wrong.
 */
function adoptedActivityLog(Closure $change): void
{
    Schema::table('activity_log', $change);
}

it('fails when an adopted table lacks a chain column the first write fills', function (): void {
    adoptedActivityLog(function (Blueprint $table): void {
        $table->dropIndex('activity_log_chain_key_id');
    });
    adoptedActivityLog(function (Blueprint $table): void {
        $table->dropColumn('chain_key');
    });

    $this->artisan('audit:check')->assertExitCode(1);

    // The write audit:check now refuses to deploy would have failed:
    expect(fn () => activity()->log('first write'))->toThrow(QueryException::class);
});

it('fails when an index the package queries by is missing', function (string $index, string $message): void {
    adoptedActivityLog(fn (Blueprint $table) => $table->dropIndex($index));

    $this->artisan('audit:check')
        ->expectsOutput("The activity_log table has no index on ({$message}).")
        ->assertExitCode(1);
})->with([
    ['activity_log_chain_key_id', 'chain_key, id'],
    ['activity_log_retain_until_index', 'retain_until'],
    ['activity_log_actor_principal_public_id_index', 'actor_principal_public_id'],
    ['activity_log_owner_principal_public_id_index', 'owner_principal_public_id'],
    ['activity_log_organisation_created_at', 'organisation_id, created_at'],
]);

it('fails when public_id is indexed but not unique', function (): void {
    adoptedActivityLog(fn (Blueprint $table) => $table->dropUnique('activity_log_public_id_unique'));
    adoptedActivityLog(fn (Blueprint $table) => $table->index('public_id'));

    $this->artisan('audit:check')
        ->expectsOutput('The activity_log table has no unique index on (public_id).')
        ->assertExitCode(1);
});

it('fails when a hash column is narrower than the tagged hashes', function (): void {
    adoptedActivityLog(fn (Blueprint $table) => $table->char('content_hash', 64)->nullable()->change());

    $this->artisan('audit:check')->assertExitCode(1)
        ->expectsOutputToContain('stores content_hash in');
})->skip(fn (): bool => DB::getDriverName() === 'sqlite', 'SQLite has no varchar length');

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
