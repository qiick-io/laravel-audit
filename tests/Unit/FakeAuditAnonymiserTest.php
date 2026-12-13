<?php

declare(strict_types=1);

use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Erasure\ErasureReport;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Testing\FakeAuditAnonymiser;

it('provides configured audit erasure and export results without querying the database', function (): void {
    $stores = ['activity_log' => ['deleted' => 0, 'anonymised' => 2, 'kept' => 1, 'reason' => 'legal_hold']];
    $exportRows = [['description' => 'test evidence']];
    $anonymiser = new FakeAuditAnonymiser(anonymisedRows: 2, erasureStores: $stores, exportRows: $exportRows);
    $subject = new ErasureSubjectData([new MorphReferenceData('user', '1')], 'erased');
    $activity = new Activity;

    expect($anonymiser->anonymise($subject)->rows)->toBe(2)
        ->and($anonymiser->anonymiseForErasure($activity, $subject, [], null, 'DELETE', true)->toArray())
        ->toBe((new ErasureReport('qiick/laravel-audit', 'DELETE', true, $stores))->toArray())
        ->and($anonymiser->ownedRowsForExport($activity, $subject, [], null))->toBe($exportRows);
});

it('provides empty results by default', function (): void {
    $anonymiser = new FakeAuditAnonymiser;
    $subject = new ErasureSubjectData([new MorphReferenceData('user', '1')], 'erased');
    $activity = new Activity;

    expect($anonymiser->anonymise($subject)->rows)->toBe(0)
        ->and($anonymiser->anonymiseForErasure($activity, $subject, [], null, 'ANONYMISE', false)->toArray())
        ->toBe((new ErasureReport('qiick/laravel-audit', 'ANONYMISE', false, []))->toArray())
        ->and($anonymiser->ownedRowsForExport($activity, $subject, [], null))->toBe([]);
});
