<?php

declare(strict_types=1);

namespace Qiick\Audit\Testing;

use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Data\AnonymisationReportData;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Erasure\ErasureReport;
use Qiick\Audit\Models\Activity;

/**
 * Supplies canned results to product erasure and export tests without
 * querying or mutating the audit store or dispatching events.
 *
 * @api
 */
final readonly class FakeAuditAnonymiser implements AuditAnonymiserContract
{
    /**
     * @param  array<string, array{deleted: int, anonymised: int, kept: int, reason: ?string}>  $erasureStores
     * @param  list<array<array-key, mixed>>  $exportRows
     */
    public function __construct(
        private int $anonymisedRows = 0,
        private array $erasureStores = [],
        private array $exportRows = [],
    ) {}

    public function anonymise(ErasureSubjectData $subject): AnonymisationReportData
    {
        return new AnonymisationReportData($this->anonymisedRows);
    }

    public function anonymiseForErasure(
        Activity $activityModel,
        ErasureSubjectData $subject,
        array $publicIds,
        ?string $organisationId,
        string $mode,
        bool $isDryRun,
    ): ErasureReport {
        return new ErasureReport('qiick/laravel-audit', $mode, $isDryRun, $this->erasureStores);
    }

    public function ownedRowsForExport(
        Activity $activityModel,
        ErasureSubjectData $subject,
        array $publicIds,
        ?string $organisationId,
    ): iterable {
        return $this->exportRows;
    }
}
