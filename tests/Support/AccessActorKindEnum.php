<?php

declare(strict_types=1);

namespace Qiick\Audit\Tests\Support;

/** Provides supported actor kinds for tests that run without laravel-access. */
enum AccessActorKindEnum: string
{
    case WebSession = 'web_session';
    case ApiKey = 'api_key';
    case OAuthGrant = 'oauth_grant';
    case PublicApi = 'public_api';
    case Unattended = 'unattended';
}
