<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Contracts\Container\Container;
use Illuminate\Log\Context\Repository as ContextRepository;
use Illuminate\Support\Collection;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Qiick\Audit\AuditContext;
use Qiick\Audit\Contracts\AuditActorResolverContract;
use Qiick\Audit\Contracts\OrganisationResolverContract;
use Qiick\Audit\Data\AuditActorData;
use Qiick\Audit\Models\Activity;

/**
 * Writes the server-side attribution of a row just before it is stored,
 * after every product beforeLogging callback. The server writes last so a
 * caller cannot forge the actor, the request details or the organisation:
 *
 * - reserved property keys carry the ip and user agent of a routed HTTP request
 *   only (none in a console command or a queued job); any caller value is
 *   removed even when the server has none;
 * - a credential's owner principal replaces the caller's causer. Otherwise an
 *   explicit causedBy() / causedByAnonymous() stands, so an admin stopping an
 *   impersonation is recorded as the causer, not the impersonated user;
 * - the acting and owning principals come from the actor resolver only;
 * - the organisation comes from an explicit stamp or the product resolver,
 *   never from properties, and is always a UUID;
 * - the request id comes from the `request_id` key of Laravel's context (the
 *   key qiick/laravel-http-basics sets) only when it is a safe token of at
 *   most 128 characters; any other value is left out with a warning.
 *
 * @internal
 */
final class ActivityAttributionService
{
    /** The request_id column is string(128); longer or unsafe tokens are dropped. */
    private const int MAX_REQUEST_ID_LENGTH = 128;

    public function __construct(
        private readonly Container $container,
        private readonly ConfigRepository $config,
        private readonly AuditActorResolverContract $actorResolver,
        private readonly OrganisationResolverContract $organisationResolver,
    ) {}

    public function attribute(Activity $activity): void
    {
        $actor = $this->actorResolver->current();

        if ($actor->isCredential() && $actor->causer !== null) {
            $activity->causer()->associate($actor->causer);
        }

        $activity->properties = $this->propertiesWithAttribution($activity->properties, $actor);
        $activity->organisation_id = $this->organisationId($activity);
        $activity->actor_principal_public_id = $actor->actorPrincipalPublicId;
        $activity->owner_principal_public_id = $actor->ownerPrincipalPublicId;
        $activity->request_id = $this->requestId();
        $activity->setAttribute('api_key_id', $actor->apiKeyId);
        $activity->setAttribute('api_key_created_by', Activity::lookupUuid($actor->apiKeyCreatedBy));
        $activity->setAttribute('subject_morph_uuid', Activity::lookupUuid($activity->getAttribute(Activity::idColumn('subject_id'))));
        $activity->setAttribute('causer_morph_uuid', Activity::lookupUuid($activity->getAttribute(Activity::idColumn('causer_id'))));
    }

    /**
     * @param  Collection<array-key, mixed>|null  $properties
     * @return Collection<array-key, mixed>
     */
    private function propertiesWithAttribution(?Collection $properties, AuditActorData $actor): Collection
    {
        $request = AuditContext::httpRequest();
        $userAgent = $request?->userAgent();
        $userAgent = SecretAttributeFloorService::hasSecretValue($userAgent) ? SecretAttributeFloorService::REDACTED : $userAgent;
        $maxUserAgentLength = $this->configuredUserAgentMaxLength();

        // A reserved key is always removed: merge only the values the server
        // actually has, after dropping every key the caller supplied.
        $reservedValues = [
            'ip' => $request?->ip(),
            'user_agent' => $userAgent === null ? null : mb_substr($userAgent, 0, $maxUserAgentLength),
            'actor_kind' => $actor->actorKind,
            'api_key_id' => $actor->apiKeyId,
            'api_key_prefix' => $actor->apiKeyPrefix,
            'api_key_created_by' => $actor->apiKeyCreatedBy,
            'oauth_client_id' => $actor->oauthClientId,
            // Reserved for impersonation after 1.0: the package will write it,
            // so a caller's value is always removed until then.
            'impersonator_id' => null,
            ActivityChainService::ERASED_IDS_PROPERTY => null,
            ActivityChainService::ERASED_ROWS_PROPERTY => null,
            ActivityChainService::ERASURE_ORGANISATION_PROPERTY => null,
        ];

        return collect($properties ?? [])
            ->except(array_keys($reservedValues))
            ->merge(array_filter($reservedValues, fn (?string $value): bool => $value !== null));
    }

    private function organisationId(Activity $activity): ?string
    {
        $organisationId = $activity->organisation_id
            ?? $this->organisationResolver->resolve($activity->subject, $activity->causer);

        if ($organisationId === null) {
            return null;
        }

        if (! Str::isUuid($organisationId)) {
            throw new InvalidArgumentException('organisation_id must be a UUID.');
        }

        return strtolower($organisationId);
    }

    private function requestId(): ?string
    {
        $context = $this->container->make(ContextRepository::class);

        if (! $context->has('request_id')) {
            return null;
        }

        $requestId = $context->get('request_id');
        $pattern = '/\A[A-Za-z0-9._:-]{1,'.self::MAX_REQUEST_ID_LENGTH.'}\z/';

        if (is_string($requestId) && preg_match($pattern, $requestId) === 1) {
            return $requestId;
        }

        // A request id that cannot be stored safely is never written, but the
        // gap in correlation is reported rather than silent.
        $this->container->make('log')->warning(
            'The request_id in the Laravel context is not a token of 1 to '.self::MAX_REQUEST_ID_LENGTH.' [A-Za-z0-9._:-] characters: the activity row is stored without it.',
        );

        return null;
    }

    private function configuredUserAgentMaxLength(): int
    {
        $maxLength = $this->config->get('audit.user_agent_max_length');

        if (! is_int($maxLength) || $maxLength < 1) {
            throw new InvalidArgumentException('audit.user_agent_max_length must be a positive integer.');
        }

        return $maxLength;
    }
}
