<?php

declare(strict_types=1);

namespace Qiick\Audit\Data;

/**
 * What one erasure changed: the number of activity rows it anonymised. A
 * second run over the same subject reports 0.
 *
 * @api
 */
// design §4: readonly value object in Data/, not an interface.
readonly class AnonymisationReportData
{
    public function __construct(public int $rows) {}
}
