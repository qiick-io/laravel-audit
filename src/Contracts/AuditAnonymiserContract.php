<?php

declare(strict_types=1);

namespace Qiick\Audit\Contracts;

use Qiick\Audit\Data\AnonymisationReportData;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Erasure\ErasureReport;
use Qiick\Audit\Models\Activity;

/**
 * GDPR erasure of the audit data about one person: the single anonymiser
 * surface of the package and the fleet eraser (AuditEraser).
 *
 * A product replacement implements this one contract. Adding a method to it is
 * breaking for every product that implements it, so a new method is a major
 * version, never a minor or patch release.
 *
 * Invariants every implementation keeps (docs/reference-schema.md):
 * - rows are selected by stored links to the person. A null organisation
 *   includes the person's linked rows across organisations;
 * - match free text by whole tokens using the person's public UUIDs, verified
 *   emails and recorded IP literals. Scrub names through personal keys;
 * - a row under legal hold (`retain_until` after now, read from the locked
 *   row) is left exactly as it is; AuditEraser rolls an erasure back when a
 *   held row changed;
 * - every scrubbed row gets `anonymised_at`. In a fleet erasure, AuditEraser
 *   deletes the personal salt and records a proof for replacement anonymisers,
 *   including when they scrub an already erased row. A direct `anonymise()`
 *   implementation handles both steps itself;
 * - a delegated row (`owner_principal_public_id` set) belongs to its owner
 *   only, never to the acting principal's other owners.
 *
 * @api
 */
interface AuditAnonymiserContract
{
    /**
     * Scrubs one person's rows outside a fleet erasure and dispatches
     * ActivityAnonymisedEvent after the commit.
     */
    public function anonymise(ErasureSubjectData $subject): AnonymisationReportData;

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

    /**
     * The rows GDPR Art. 15 / 20 exports for one person, selected exactly as
     * erasure selects them. Read-only: no write, event or cached state. The
     * export service decides which columns leave the package.
     *
     * @param  list<string>  $publicIds
     * @return iterable<array-key, array<array-key, mixed>> raw database rows, keyed by column name
     */
    public function ownedRowsForExport(
        Activity $activityModel,
        ErasureSubjectData $subject,
        array $publicIds,
        ?string $organisationId,
    ): iterable;
}
