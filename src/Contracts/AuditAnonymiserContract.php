<?php

declare(strict_types=1);

namespace Qiick\Audit\Contracts;

use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Erasure\ErasureReport;
use Qiick\Audit\Models\Activity;

/**
 * GDPR erasure of the audit data about one person: the single anonymiser
 * surface of the package and the fleet eraser (AuditEraser).
 * It extends the 0.x AuditAnonymiser interface so a product anonymiser that
 * implements the direct-erasure method keeps its binding; fleet erasure
 * additionally checks for this contract before calling anonymiseForErasure().
 *
 * @api
 */
interface AuditAnonymiserContract extends AuditAnonymiser
{
    /**
     * Runs inside the eraser's transaction on the configured activity model's
     * connection. A dry run predicts the same counts without writing. Apply
     * the organisation filter when given and leave event dispatch to the eraser.
     *
     * @param  list<string>  $publicIds  The person's user, principal and credential UUIDs.
     */
    public function anonymiseForErasure(
        Activity $activityModel,
        ErasureSubjectData $subject,
        array $publicIds,
        ?string $organisationId,
        string $mode,
        bool $isDryRun,
    ): ErasureReport;
}
