<?php

declare(strict_types=1);

namespace Qiick\Audit\Data;

use Qiick\Audit\Events\RetentionCapExceededEvent;

/** @api The deletion and context counts, or their preview, and the measured unmet caps from one bounded run. */
final readonly class RetentionPurgeResultData
{
    /**
     * @param  list<RetentionCapExceededEvent>  $unmetCaps
     * @param  list<string>  $failedChains
     */
    public function __construct(
        public int $generalRows,
        public int $securityRows,
        public bool $hasRemainingWork,
        public array $unmetCaps,
        public int $clearedContextRows = 0,
        public array $failedChains = [],
    ) {}
}
