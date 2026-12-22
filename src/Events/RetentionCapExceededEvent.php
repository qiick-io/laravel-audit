<?php

declare(strict_types=1);

namespace Qiick\Audit\Events;

/** @api A live prune could not reach a configured cap. Null names the whole table. */
final readonly class RetentionCapExceededEvent
{
    public function __construct(
        public ?string $logName,
        public int $maxRows,
        public int $excessRows,
    ) {}
}
