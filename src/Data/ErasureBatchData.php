<?php

declare(strict_types=1);

namespace Qiick\Audit\Data;

use Carbon\CarbonImmutable;

/**
 * What one ActivityAnonymiser::anonymiseBatch() call did, and where the next
 * one continues.
 *
 * @api
 */
final readonly class ErasureBatchData
{
    /**
     * @param  int  $lastId  pass it as `$afterId` of the next batch
     * @param  int  $anonymisedRows  the rows this batch changed
     * @param  CarbonImmutable|null  $heldUntil  when the first legal hold met in this batch ends; the erasure has to start again from id 0 then
     * @param  bool  $hasMoreRows  whether another batch is needed
     */
    public function __construct(
        public int $lastId,
        public int $anonymisedRows,
        public ?CarbonImmutable $heldUntil,
        public bool $hasMoreRows,
    ) {}
}
