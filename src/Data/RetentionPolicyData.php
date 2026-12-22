<?php

declare(strict_types=1);

namespace Qiick\Audit\Data;

/** @api The effective policy for one log, including the shared table cap. */
final readonly class RetentionPolicyData
{
    public function __construct(
        public int $keepLatest,
        public int $minimumAgeDays,
        public int $maxAgeDays,
        public ?int $maxRows,
        public ?int $totalMaxRows,
    ) {}
}
