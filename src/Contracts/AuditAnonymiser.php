<?php

declare(strict_types=1);

namespace Qiick\Audit\Contracts;

use Qiick\Audit\Data\AnonymisationReportData;
use Qiick\Audit\Data\ErasureSubjectData;

/**
 * @deprecated Use Qiick\Audit\Contracts\AuditAnonymiserContract. A product
 * anonymiser written for 0.x still satisfies this direct-erasure method.
 *
 * @api
 */
interface AuditAnonymiser
{
    public function anonymise(ErasureSubjectData $subject): AnonymisationReportData;
}
