<?php

declare(strict_types=1);

use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Str;
use Qiick\Audit\Contracts\AnonymisationReport;
use Qiick\Audit\Contracts\AuditActor;
use Qiick\Audit\Contracts\AuditActorResolver;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Contracts\ErasureSubject;
use Qiick\Audit\Contracts\FleetAuditAnonymiserContract;
use Qiick\Audit\Contracts\OrganisationResolver;
use Qiick\Audit\Data\AuditActorData;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Erasure\ErasureReport;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Resolvers\NullOrganisationResolver;
use Qiick\Audit\Resolvers\RequestAttributeActorResolver;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;

/*
 * The 0.x names are aliases, not subclasses: code and bindings a beta adopter
 * wrote against them keep working after the rename to the canonical names.
 */

uses(DatabaseMigrations::class);

it('passes the default resolvers to parameters typed with the 0.x interface names', function (): void {
    $actorResolver = (fn (AuditActorResolver $resolver): AuditActorResolver => $resolver)(app(AuditActorResolver::class));
    $organisationResolver = (fn (OrganisationResolver $resolver): OrganisationResolver => $resolver)(app(OrganisationResolver::class));

    expect($actorResolver)->toBeInstanceOf(RequestAttributeActorResolver::class)
        ->and($organisationResolver)->toBeInstanceOf(NullOrganisationResolver::class)
        ->and((fn (AuditActor $actor): AuditActor => $actor)($actorResolver->current()))->toBeInstanceOf(AuditActorData::class);
});

it('still loads a beta.2 fleet anonymiser declared with the 0.x names', function (): void {
    $anonymiser = new class implements FleetAuditAnonymiserContract
    {
        public function anonymise(ErasureSubject $subject): AnonymisationReport
        {
            return new AnonymisationReport(0);
        }

        public function anonymiseForErasure(Activity $activityModel, ErasureSubject $subject, array $publicIds, ?string $organisationId, string $mode, bool $isDryRun): ErasureReport
        {
            throw new LogicException('Not called: the test only loads the class.');
        }
    };

    expect($anonymiser)->toBeInstanceOf(AuditAnonymiserContract::class);
});

it('erases with a product anonymiser bound only under the canonical contract', function (): void {
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
    $report = new ErasureReport('audit', AuditEraser::DELETE, true, []);
    $anonymiser = Mockery::mock(AuditAnonymiserContract::class);
    $anonymiser->shouldReceive('anonymiseForErasure')->once()->andReturn($report);
    app()->instance(AuditAnonymiserContract::class, $anonymiser);

    expect(app(AuditEraser::class)->erase('420000', (string) Str::uuid(), AuditEraser::DELETE, dryRun: true))->toBe($report);
});
