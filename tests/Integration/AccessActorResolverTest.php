<?php

declare(strict_types=1);

use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Access\Data\ActorContextData;
use Qiick\Access\Enums\ActorKindEnum;
use Qiick\Access\Laravel\AccessContext;
use Qiick\Access\Laravel\AccessServiceProvider;
use Qiick\Audit\Contracts\AuditActorResolverContract;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;
use Qiick\Audit\Tests\Support\PackageTestCase;

uses(PackageTestCase::class);

it('takes the verified actor from the real laravel-access provider', function (): void {
    expect(interface_exists(ActorResolverContract::class))->toBeTrue();
    // The provider exposes the resolver during registration. Boot requires a product's roles and policies.
    (new AccessServiceProvider(app()))->register();
    $accessUser = new AuthenticatableRecord;
    $this->actingAs(new AuthenticatableRecord);
    AccessContext::enter(new ActorContextData(ActorKindEnum::PublicApi, $accessUser));

    $actor = app(AuditActorResolverContract::class)->current();

    expect($actor->actorKind)->toBe('public_api')
        ->and($actor->causer)->toBe($accessUser);
});
