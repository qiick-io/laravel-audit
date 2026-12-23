<?php

declare(strict_types=1);

namespace Qiick\Audit\Data;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Str;
use InvalidArgumentException;

/**
 * Who acted, as bound by the server after it verified a credential; never
 * request input.
 *
 * The ids it carries leave the database in `properties`, so they are public
 * ids only: `apiKeyId` and `oauthClientId` are UUIDs and `apiKeyCreatedBy` is
 * the creator's public id, never an internal bigint.
 *
 * `actorPrincipalPublicId` is the principal that acted (an AI agent, a
 * service account, the person's own principal) and `ownerPrincipalPublicId`
 * the principal it acts for, so "everything agent X did for Y" and erasure
 * of Y read two indexed columns instead of JSON. Both are public UUIDs.
 *
 * @api
 */
final readonly class AuditActorData
{
    /** The nil UUID is never a public key a product can show. */
    private const string NIL_UUID = '00000000-0000-0000-0000-000000000000';

    /** Display prefixes longer than this are treated as a whole key, not a prefix. */
    public const int API_KEY_PREFIX_MAX_LENGTH = 32;

    public ?string $apiKeyId;

    public ?string $oauthClientId;

    public ?string $actorPrincipalPublicId;

    public ?string $ownerPrincipalPublicId;

    public ?string $apiKeyCreatedBy;

    public function __construct(
        public ?Model $causer,
        public string $actorKind,
        ?string $apiKeyId = null,
        public ?string $apiKeyPrefix = null,
        ?string $apiKeyCreatedBy = null,
        ?string $oauthClientId = null,
        ?string $actorPrincipalPublicId = null,
        ?string $ownerPrincipalPublicId = null,
    ) {
        if (! in_array($actorKind, self::actorKinds(), true)) {
            throw new InvalidArgumentException("Unknown actor kind [{$actorKind}].");
        }

        if ($apiKeyPrefix === '') {
            throw new InvalidArgumentException('api_key_prefix must not be empty.');
        }

        if (is_string($apiKeyPrefix) && mb_strlen($apiKeyPrefix) > self::API_KEY_PREFIX_MAX_LENGTH) {
            throw new InvalidArgumentException('api_key_prefix must be at most '.self::API_KEY_PREFIX_MAX_LENGTH.' characters.');
        }

        $apiKeyCreatedBy = $apiKeyCreatedBy === null ? null : trim($apiKeyCreatedBy);

        if ($apiKeyCreatedBy !== null && ($apiKeyCreatedBy === '' || ctype_digit($apiKeyCreatedBy))) {
            throw new InvalidArgumentException('api_key_created_by must be the creator\'s public id, never an internal id.');
        }

        $this->apiKeyCreatedBy = $apiKeyCreatedBy;

        $this->apiKeyId = self::publicUuid($apiKeyId, 'api_key_id must be the key\'s public UUID.');
        $this->oauthClientId = self::publicUuid($oauthClientId, 'oauth_client_id must be the client\'s UUID.');
        $this->actorPrincipalPublicId = self::publicUuid($actorPrincipalPublicId, 'actor_principal_public_id must be the principal\'s public UUID.');
        $this->ownerPrincipalPublicId = self::publicUuid($ownerPrincipalPublicId, 'owner_principal_public_id must be the principal\'s public UUID.');
    }

    /**
     * Actor kinds shared with qiick/laravel-access, so a row can be read by
     * both packages without translating the value.
     *
     * @return list<string>
     */
    public static function actorKinds(): array
    {
        return ['web_session', 'api_key', 'oauth_grant', 'public_api', 'unattended'];
    }

    /** A credential acts: an API key or an OAuth grant, whose owner is the causer. */
    public function isCredential(): bool
    {
        return in_array($this->actorKind, ['api_key', 'oauth_grant'], true);
    }

    private static function publicUuid(?string $uuid, string $message): ?string
    {
        if ($uuid === null) {
            return null;
        }

        $uuid = strtolower($uuid);

        if (! Str::isUuid($uuid) || $uuid === self::NIL_UUID) {
            throw new InvalidArgumentException($message);
        }

        return $uuid;
    }
}
