<?php

declare(strict_types=1);

namespace Qiick\Audit\Data;

/** @api The deployment or settings-page readiness result. */
final readonly class AuditReadinessData
{
    public bool $isReady;

    /** @param list<string> $problems */
    public function __construct(public array $problems)
    {
        $this->isReady = $problems === [];
    }
}
