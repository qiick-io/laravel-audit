<?php

declare(strict_types=1);

namespace Qiick\Audit\Resolvers;

use BackedEnum;
use Composer\InstalledVersions;
use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Model;
use LogicException;
use Qiick\Audit\AuditContext;
use Qiick\Audit\Contracts\AuditActorResolverContract;
use Qiick\Audit\Data\AuditActorData;

/**
 * Resolves the actor from the verified credential or the application's auth state.
 *
 * 1. A credential bound through AuditContext::bindCredential() wins.
 * 2. With qiick/laravel-access installed, its ActorResolverContract supplies
 *    the actor kind and the user. A missing binding fails attribution.
 * 3. Without laravel-access, a signed-in user is a web session causer and
 *    an absent user is unattended.
 *
 * A signed-in user that is not an Eloquent model cannot be a morph causer,
 * so it is recorded as the actor kind only.
 *
 * @api
 */
final class RequestAttributeActorResolver implements AuditActorResolverContract
{
    /** laravel-access's resolver, referenced by name so it stays optional. */
    private const string ACCESS_ACTOR_RESOLVER = 'Qiick\Access\Contracts\ActorResolverContract';

    public function __construct(
        private readonly Container $container,
        private readonly AuthFactory $auth,
    ) {}

    /** @throws LogicException If the optional access integration cannot provide attribution. */
    public function current(): AuditActorData
    {
        $credential = AuditContext::credential();

        if ($credential !== null) {
            return $credential;
        }

        if ($this->container->bound(self::ACCESS_ACTOR_RESOLVER)) {
            return $this->fromAccessContext();
        }

        if (InstalledVersions::isInstalled('qiick/laravel-access')) {
            throw new LogicException('qiick/laravel-access is installed, but its ActorResolverContract is not bound.');
        }

        $user = $this->auth->guard()->user();

        if ($user === null) {
            return new AuditActorData(null, 'unattended');
        }

        return new AuditActorData($user instanceof Model ? $user : null, 'web_session');
    }

    private function fromAccessContext(): AuditActorData
    {
        $accessResolver = $this->container->make(self::ACCESS_ACTOR_RESOLVER);

        if (! is_object($accessResolver) || ! method_exists($accessResolver, 'current')) {
            throw new LogicException('The laravel-access ActorResolverContract must return an ActorContextData with an ActorKindEnum.');
        }

        $actorContext = $accessResolver->current();

        if (! is_object($actorContext)
            || ! property_exists($actorContext, 'kind')
            || ! $actorContext->kind instanceof BackedEnum
            || ! is_string($actorContext->kind->value)) {
            throw new LogicException('The laravel-access ActorResolverContract must return an ActorContextData with an ActorKindEnum.');
        }

        $user = property_exists($actorContext, 'user') ? $actorContext->user : null;

        return new AuditActorData($user instanceof Model ? $user : null, $actorContext->kind->value);
    }
}
