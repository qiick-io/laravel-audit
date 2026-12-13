<?php

declare(strict_types=1);

use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Str;
use Qiick\Audit\Anonymisation\ActivityAnonymiser;
use Qiick\Audit\Contracts\AuditActorResolverContract;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Contracts\OrganisationResolverContract;
use Qiick\Audit\Data\AuditActorData;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Erasure\ErasureReport;
use Qiick\Audit\Export\AuditExporter;
use Qiick\Audit\Resolvers\NullOrganisationResolver;
use Qiick\Audit\Resolvers\RequestAttributeActorResolver;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;

/*
 * The 29/11 aliases and wrapper names are gone before the RC. A beta adopter
 * must move to the canonical name; the upgrade table records every rename.
 */

uses(DatabaseMigrations::class);

/** @return list<string> */
function removedPreReleaseNames(): array
{
    return [
        'Qiick\Audit\Contracts\AnonymisationReport',
        'Qiick\Audit\Contracts\AuditActor',
        'Qiick\Audit\Contracts\ErasureSubject',
        'Qiick\Audit\Contracts\MorphRef',
        'Qiick\Audit\Contracts\AuditActorResolver',
        'Qiick\Audit\Contracts\OrganisationResolver',
        'Qiick\Audit\Contracts\FleetAuditAnonymiserContract',
        'Qiick\Audit\Contracts\AuditAnonymiser',
        'Qiick\Audit\Support\ActivityAttributor',
        'Qiick\Audit\Support\ActivityLogger',
        'Qiick\Audit\Support\AuditCommitService',
        'Qiick\Audit\Support\RetentionPurger',
        'Qiick\Audit\Support\SecretAttributeFloor',
        'Qiick\Audit\Concerns\CausesActivity',
        'Qiick\Audit\Concerns\HasActivity',
        'Qiick\Audit\Concerns\LogsActivity',
    ];
}

it('does not define any 29/11 alias or wrapper name', function (): void {
    foreach (removedPreReleaseNames() as $removedName) {
        expect(class_exists($removedName) || interface_exists($removedName) || trait_exists($removedName))
            ->toBeFalse("{$removedName} must not exist before the RC.");
    }
});

it('resolves every product-replaceable service through its canonical contract', function (): void {
    $actorResolver = (fn (AuditActorResolverContract $resolver): AuditActorResolverContract => $resolver)(app(AuditActorResolverContract::class));
    $organisationResolver = (fn (OrganisationResolverContract $resolver): OrganisationResolverContract => $resolver)(app(OrganisationResolverContract::class));
    $anonymiser = (fn (AuditAnonymiserContract $anonymiser): AuditAnonymiserContract => $anonymiser)(app(AuditAnonymiserContract::class));

    expect($actorResolver)->toBeInstanceOf(RequestAttributeActorResolver::class)
        ->and($organisationResolver)->toBeInstanceOf(NullOrganisationResolver::class)
        ->and($anonymiser)->toBeInstanceOf(ActivityAnonymiser::class)
        ->and((fn (AuditActorData $actor): AuditActorData => $actor)($actorResolver->current()))->toBeInstanceOf(AuditActorData::class)
        ->and(app(AuditEraser::class))->toBeInstanceOf(AuditEraser::class)
        ->and(app(AuditExporter::class))->toBeInstanceOf(AuditExporter::class);
});

it('still erases with a product anonymiser bound under the canonical contract', function (): void {
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
    $report = new ErasureReport('qiick/laravel-audit', AuditEraser::DELETE, true, []);
    $anonymiser = Mockery::mock(AuditAnonymiserContract::class);
    $anonymiser->shouldReceive('anonymiseForErasure')->once()->andReturn($report);
    app()->instance(AuditAnonymiserContract::class, $anonymiser);

    expect(app(AuditEraser::class)->erase('420000', (string) Str::uuid(), AuditEraser::DELETE, dryRun: true))->toBe($report);
});
