<?php

declare(strict_types=1);

namespace Qiick\Audit\Testing;

use Qiick\Audit\Contracts\AuditActorResolverContract;
use Qiick\Audit\Data\AuditActorData;

/**
 * Supplies a known actor to product tests without resolving a request.
 *
 * @api
 */
final readonly class FakeAuditActorResolver implements AuditActorResolverContract
{
    public function __construct(private AuditActorData $actor) {}

    public function current(): AuditActorData
    {
        return $this->actor;
    }
}
