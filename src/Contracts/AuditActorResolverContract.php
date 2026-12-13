<?php

declare(strict_types=1);

namespace Qiick\Audit\Contracts;

use Qiick\Audit\Data\AuditActorData;

/**
 * Who acted, as bound by the server after it verified a credential. Never
 * request input (design §4); the default is RequestAttributeActorResolver.
 *
 * @api
 */
interface AuditActorResolverContract
{
    public function current(): AuditActorData;
}
