<?php

declare(strict_types=1);

namespace Qiick\Audit\Data;

use Qiick\Audit\Enums\AuditReadinessProblemEnum;

/** @api The deployment or settings-page readiness result. */
final readonly class AuditReadinessData
{
    public bool $isReady;

    /**
     * @param  list<string>  $problems
     * @param  list<AuditReadinessProblemEnum>  $codes  the code of each problem, in the same order
     */
    public function __construct(public array $problems, public array $codes = [])
    {
        $this->isReady = $problems === [];
    }
}
