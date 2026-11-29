<?php

declare(strict_types=1);

namespace Qiick\Audit\Contracts;

use Qiick\Audit\Data\AuditActorData;

/**
 * @deprecated Use Qiick\Audit\Data\AuditActorData. This name stays for 0.x callers.
 *
 * @api
 */
// @pest-arch-ignore-next-line — deprecated 0.x value object; Data name is canonical
readonly class AuditActor extends AuditActorData {}
