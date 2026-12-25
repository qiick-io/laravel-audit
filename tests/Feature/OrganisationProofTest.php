<?php

declare(strict_types=1);

use Illuminate\Database\Schema\Blueprint;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Audit\Anonymisation\ActivityAnonymiser;
use Qiick\Audit\Audit;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Services\ActivityChainService;

/*
 * A product may declare activity_log.organisation_id NOT NULL. A proof of
 * changed entries then has to carry the organisation of those entries.
 */

uses(DatabaseMigrations::class);

const PROOF_ORGANISATIONS = ['0193a3b0-7c1d-7000-8000-0000000000a1', '0193a3b0-7c1d-7000-8000-0000000000a2'];

/** One old entry per organisation, sealed in the chain of that organisation. */
function sealedOrganisationEntries(): void
{
    foreach (PROOF_ORGANISATIONS as $organisationId) {
        DB::table('activity_log')->insert([
            'public_id' => (string) Str::uuid7(), 'log_name' => 'auth', 'description' => 'Signed in',
            'causer_type' => 'user', 'causer_id' => '7', 'properties' => json_encode(['ip' => '192.0.2.7']),
            'organisation_id' => $organisationId, 'chain_key' => $organisationId, 'created_at' => now('UTC')->subDays(731),
        ]);
    }

    test()->artisan('audit:seal')->assertSuccessful();
}

it('proves changed entries in their own organisation on a NOT NULL column', function (Closure $change): void {
    Schema::table('activity_log', fn (Blueprint $table) => $table->uuid('organisation_id')->nullable(false)->change());
    sealedOrganisationEntries();

    $change();

    $proofs = DB::table('activity_log')->where('is_erasure_record', true)->orderBy('organisation_id')->get();

    expect($proofs->pluck('organisation_id')->all())->toBe(PROOF_ORGANISATIONS)
        ->and($proofs->pluck('chain_key')->all())->toBe(PROOF_ORGANISATIONS)
        ->and(DB::table('activity_log')->where('properties', 'like', '%192.0.2.7%')->count())->toBe(0);

    $this->artisan('audit:verify')->assertSuccessful();
    $this->travel(10)->minutes();
    $this->artisan('audit:seal')->assertSuccessful();
    $this->artisan('audit:verify')->assertSuccessful();
})->with([
    'audit:prune clears expired context' => [fn () => test()->artisan('audit:prune')->assertSuccessful()],
    'a batched erasure' => [fn () => app(ActivityAnonymiser::class)->anonymiseBatch(
        new ErasureSubjectData([new MorphReferenceData('user', '7')], Audit::erasureTombstone(), ['192.0.2.7']),
        [(string) Str::uuid7()], 0, 100,
    )],
    'a change the product made itself' => [fn () => DB::transaction(function (): void {
        DB::table('activity_log')->update(['properties' => '{}']);
        Audit::recordErasure(DB::table('activity_log')->pluck('public_id')->all());
    })],
]);

it('keeps one proof in the instance chain where the column is nullable', function (): void {
    sealedOrganisationEntries();

    $this->artisan('audit:prune')->assertSuccessful();

    expect(DB::table('activity_log')->where('is_erasure_record', true)->sole())->organisation_id->toBeNull()->chain_key->toBeNull();
    $this->artisan('audit:verify')->assertSuccessful();
});

it('keeps the organisation a scoped erasure asks for on a NOT NULL column', function (): void {
    Schema::table('activity_log', fn (Blueprint $table) => $table->uuid('organisation_id')->nullable(false)->change());
    sealedOrganisationEntries();
    $foreignId = DB::table('activity_log')->where('organisation_id', PROOF_ORGANISATIONS[1])->value('public_id');

    ActivityChainService::recordErasure(DB::connection(), 'activity_log', config(), [$foreignId], PROOF_ORGANISATIONS[0]);

    // audit:verify then reports the entry outside the scope, instead of a proof that hides it.
    expect(DB::table('activity_log')->where('is_erasure_record', true)->sole()->organisation_id)->toBe(PROOF_ORGANISATIONS[0]);
    $this->artisan('audit:verify')->assertFailed();
});
