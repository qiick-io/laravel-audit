<?php

declare(strict_types=1);

use Composer\InstalledVersions;
use Illuminate\Auth\GenericUser;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Qiick\Access\Contracts\ActorResolverContract;
use Qiick\Audit\AuditContext;
use Qiick\Audit\Contracts\AuditActorResolverContract;
use Qiick\Audit\Data\AuditActorData;
use Qiick\Audit\Resolvers\RequestAttributeActorResolver;
use Qiick\Audit\Tests\Support\AccessActorKindEnum;
use Qiick\Audit\Tests\Support\AccessActorResolverFake;
use Qiick\Audit\Tests\Support\CreatesKeyedRecordTables;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;

/*
 * The default AuditActorResolverContract (design §4): a bound credential wins; else
 * the signed-in user is the causer, and actor_kind comes from laravel-access's
 * actor context when that package is installed.
 */

uses(DatabaseMigrations::class);

beforeEach(function (): void {
    CreatesKeyedRecordTables::create();
});

it('is the default AuditActorResolverContract', function (): void {
    expect(app(AuditActorResolverContract::class))->toBeInstanceOf(RequestAttributeActorResolver::class);
});

it('is unattended without a user, a credential or laravel-access', function (): void {
    $actor = app(AuditActorResolverContract::class)->current();

    expect($actor->actorKind)->toBe('unattended')
        ->and($actor->causer)->toBeNull();
});

it('makes the signed-in user a web session causer without laravel-access', function (): void {
    $user = AuthenticatableRecord::query()->create(['name' => 'web']);
    $this->actingAs($user);

    $actor = app(AuditActorResolverContract::class)->current();

    expect($actor->actorKind)->toBe('web_session')
        ->and($actor->causer?->is($user))->toBeTrue();
});

it('returns the bound credential first', function (): void {
    $this->actingAs(AuthenticatableRecord::query()->create(['name' => 'web']));
    app()->instance(ActorResolverContract::class, new stdClass);
    $credential = new AuditActorData(new AuthenticatableRecord, 'api_key', '0193a3b0-7c1d-7000-8000-000000000001');
    AuditContext::bindCredential($credential);

    expect(app(AuditActorResolverContract::class)->current())->toBe($credential);
});

it('fails when laravel-access is installed without a resolver binding', function (): void {
    $this->actingAs(new GenericUser(['id' => 5]));
    $installedPackages = require dirname(__DIR__, 2).'/vendor/composer/installed.php';
    $installedPackagesWithAccess = $installedPackages;
    $installedPackagesWithAccess['versions']['qiick/laravel-access'] = ['dev_requirement' => false];
    InstalledVersions::reload($installedPackagesWithAccess);

    try {
        expect(fn () => app(AuditActorResolverContract::class)->current())
            ->toThrow(LogicException::class, 'qiick/laravel-access is installed, but its ActorResolverContract is not bound.');
    } finally {
        InstalledVersions::reload($installedPackages);
    }
});

it('takes actor_kind and the causer from the laravel-access binding', function (AccessActorKindEnum $actorKind): void {
    $accessUser = AuthenticatableRecord::query()->create(['name' => 'access user']);
    $this->actingAs(AuthenticatableRecord::query()->create(['name' => 'guard user']));
    app()->instance(ActorResolverContract::class, new AccessActorResolverFake((object) [
        'kind' => $actorKind,
        'user' => $accessUser,
    ]));

    $actor = app(AuditActorResolverContract::class)->current();

    expect($actor->actorKind)->toBe($actorKind->value)
        ->and($actor->causer?->is($accessUser))->toBeTrue();
})->with(AccessActorKindEnum::cases());

it('has no causer when laravel-access has no user', function (): void {
    $this->actingAs(AuthenticatableRecord::query()->create(['name' => 'guard user']));
    app()->instance(ActorResolverContract::class, new AccessActorResolverFake((object) [
        'kind' => AccessActorKindEnum::Unattended,
        'user' => null,
    ]));

    $actor = app(AuditActorResolverContract::class)->current();

    expect($actor->actorKind)->toBe('unattended')
        ->and($actor->causer)->toBeNull();
});

it('refuses a laravel-access resolver that returns a malformed actor context', function (mixed $context): void {
    app()->instance(ActorResolverContract::class, new AccessActorResolverFake($context));

    expect(fn () => app(AuditActorResolverContract::class)->current())
        ->toThrow(LogicException::class, 'The laravel-access ActorResolverContract must return an ActorContextData with an ActorKindEnum.');
})->with([
    'null' => [null],
    'object without kind' => [new stdClass],
    'string kind' => [(object) ['kind' => 'web_session', 'user' => null]],
]);

it('ignores a signed-in user that is not an Eloquent model', function (): void {
    $this->actingAs(new GenericUser(['id' => 5]));

    $actor = app(AuditActorResolverContract::class)->current();

    expect($actor->actorKind)->toBe('web_session')
        ->and($actor->causer)->toBeNull();
});

it('refuses a laravel-access binding that is not a resolver', function (mixed $binding): void {
    app()->instance(ActorResolverContract::class, $binding);

    expect(fn () => app(AuditActorResolverContract::class)->current())
        ->toThrow(LogicException::class, 'The laravel-access ActorResolverContract must return an ActorContextData with an ActorKindEnum.');
})->with([
    'object without current()' => [new stdClass],
    'string' => ['resolver'],
]);

it('ignores a laravel-access user that is not an Eloquent model', function (): void {
    app()->instance(ActorResolverContract::class, new AccessActorResolverFake((object) [
        'kind' => AccessActorKindEnum::WebSession,
        'user' => new GenericUser(['id' => 5]),
    ]));

    $actor = app(AuditActorResolverContract::class)->current();

    expect($actor->actorKind)->toBe('web_session')
        ->and($actor->causer)->toBeNull();
});
