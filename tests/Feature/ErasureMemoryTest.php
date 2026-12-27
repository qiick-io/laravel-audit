<?php

declare(strict_types=1);

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\Audit\Anonymisation\ActivityAnonymiser;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Data\AnonymisationReportData;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Erasure\ErasureReport;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\ActivityChainService;
use Qiick\Audit\Services\ActivityPageService;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;

/*
 * Entries have no maximum size, so the pages an erasure reads are bounded by
 * bytes as well as by count: many oversized entries must not exceed PHP's
 * memory limit.
 */

uses(DatabaseMigrations::class);

const OVERSIZED_ROWS = 40;
const OVERSIZED_ROW_BYTES = 1024 * 1024;

/** Two copies of a full page (driver buffer and rows) plus the work on one row; all rows need at least 40 MiB. */
const MAX_ERASURE_PEAK_BYTES = 32 * 1024 * 1024;

beforeEach(function (): void {
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
});

/** @param array<string, mixed> $attributes */
function insertSizedActivity(int $bytes, array $attributes = []): int
{
    return (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'log_name' => 'default',
        'description' => 'ada@example.test imported a file',
        'causer_type' => AuthenticatableRecord::class,
        'causer_id' => '42',
        'properties' => json_encode(['email' => 'ada@example.com', 'text' => str_repeat('word ', intdiv($bytes, 5))], JSON_THROW_ON_ERROR),
        'created_at' => now('UTC')->subMinutes(10),
        ...$attributes,
    ]);
}

/** @return array{ErasureReport, int} the report and the peak memory above the start */
function eraseMeasured(bool $isDryRun = false): array
{
    $eraser = app(AuditEraser::class);
    gc_collect_cycles();
    memory_reset_peak_usage();
    $memoryBefore = memory_get_usage();
    $report = $eraser->erase('42', (string) Str::uuid7(), AuditEraser::ANONYMISE, identifiers: ['ada@example.test'], dryRun: $isDryRun);

    return [$report, memory_get_peak_usage() - $memoryBefore];
}

it('erases and proves oversized entries within a bounded peak memory', function (): void {
    foreach (range(1, OVERSIZED_ROWS) as $rowNumber) {
        insertSizedActivity(OVERSIZED_ROW_BYTES);
    }

    $publicIds = DB::table('activity_log')->orderBy('id')->pluck('public_id')->all();
    [$plan, $planPeak] = eraseMeasured(isDryRun: true);
    [$report, $peak] = eraseMeasured();

    expect($planPeak)->toBeLessThan(MAX_ERASURE_PEAK_BYTES)
        ->and($peak)->toBeLessThan(MAX_ERASURE_PEAK_BYTES)
        ->and($report->stores)->toBe($plan->stores)
        ->and($report->stores['activity_log'])->toMatchArray(['anonymised' => OVERSIZED_ROWS, 'kept' => OVERSIZED_ROWS])
        ->and(DB::table('activity_log')->where('description', 'erased imported a file')->whereNotNull('anonymised_at')->count())->toBe(OVERSIZED_ROWS);

    // Still one proof for up to 1,000 entries, in id order.
    $proof = json_decode(DB::table('activity_log')->where('is_erasure_record', true)->sole()->properties, true);
    expect(array_column($proof[ActivityChainService::ERASED_ROWS_PROPERTY], 0))->toBe($publicIds);
});

it('erases a batch of oversized entries within a bounded peak memory', function (): void {
    foreach (range(1, OVERSIZED_ROWS + 1) as $rowNumber) {
        insertSizedActivity(OVERSIZED_ROW_BYTES);
    }

    $ids = DB::table('activity_log')->orderBy('id')->pluck('id')->all();
    $subject = new ErasureSubjectData([new MorphReferenceData(AuthenticatableRecord::class, '42')], 'erased', ['ada@example.test']);
    $anonymiser = app(ActivityAnonymiser::class);
    gc_collect_cycles();
    memory_reset_peak_usage();
    $memoryBefore = memory_get_usage();
    $batch = $anonymiser->anonymiseBatch($subject, [(string) Str::uuid7()], limit: OVERSIZED_ROWS);
    $peak = memory_get_peak_usage() - $memoryBefore;

    // The limit counts entries over all pages, and the batch still has one proof.
    expect($peak)->toBeLessThan(MAX_ERASURE_PEAK_BYTES)
        ->and($batch)->toMatchObject(['lastId' => $ids[OVERSIZED_ROWS - 1], 'anonymisedRows' => OVERSIZED_ROWS, 'hasMoreRows' => true])
        ->and(DB::table('activity_log')->where('is_erasure_record', true)->count())->toBe(1)
        ->and(DB::table('activity_log')->where('description', 'ada@example.test imported a file')->pluck('id')->all())->toBe([end($ids)]);
});

it('counts each large column of an entry towards the size of a page', function (string $column): void {
    // MySQL stores at most 65,535 bytes in a description. Held entries are read but not scrubbed, which keeps this fast.
    $text = str_repeat('x', 60_000);
    $rowCount = intdiv(ActivityPageService::maxBytes(), 60_000) + 1;

    foreach (range(1, $rowCount) as $rowNumber) {
        insertSizedActivity(0, ['properties' => null, 'retain_until' => now('UTC')->addDay(), $column => $column === 'description' ? $text : json_encode($text)]);
    }

    // Not the reads of the ids (in order) and of the sizes.
    $pageReads = 0;
    DB::listen(function (QueryExecuted $query) use (&$pageReads): void {
        $pageReads += str_starts_with($query->sql, 'select') && str_contains($query->sql, 'causer_id') && ! str_contains($query->sql, 'row_bytes') && ! str_contains($query->sql, 'order by') ? 1 : 0;
    });

    expect(eraseMeasured(isDryRun: true)[0]->stores['activity_log']['kept'])->toBe($rowCount)
        ->and($pageReads)->toBe(2);
})->with(['description', 'properties', 'attribute_changes']);

it('proves erased entries of several pages so that the chain still verifies', function (): void {
    foreach (range(1, 3) as $rowNumber) {
        insertSizedActivity(intdiv(ActivityPageService::maxBytes(), 2));
    }

    $this->artisan('audit:seal')->assertSuccessful();
    eraseMeasured();
    $this->artisan('audit:verify')->assertSuccessful();

    DB::table('activity_log')->where('is_erasure_record', false)->orderByDesc('id')->limit(1)->update(['description' => 'changed later']);
    $this->artisan('audit:verify')->assertFailed();
});

it('checks oversized held entries of a product anonymiser within a bounded peak memory', function (string $change): void {
    foreach (range(1, OVERSIZED_ROWS) as $rowNumber) {
        $lastId = insertSizedActivity(OVERSIZED_ROW_BYTES, ['retain_until' => now('UTC')->addDay()]);
    }

    app()->instance(AuditAnonymiserContract::class, new class($change, $lastId) implements AuditAnonymiserContract
    {
        public function __construct(private readonly string $change, private readonly int $heldId) {}

        public function anonymise(ErasureSubjectData $subject): AnonymisationReportData
        {
            return new AnonymisationReportData(0);
        }

        public function anonymiseForErasure(Activity $activityModel, ErasureSubjectData $subject, array $publicIds, ?string $organisationId, string $mode, bool $isDryRun): ErasureReport
        {
            $held = DB::table('activity_log')->where('id', $this->heldId);
            match ($this->change) {
                'none' => null,
                'updated' => $held->update(['description' => 'scrubbed']),
                'deleted' => $held->delete(),
            };

            return new ErasureReport('qiick/laravel-audit', $mode, $isDryRun, []);
        }

        public function ownedRowsForExport(Activity $activityModel, ErasureSubjectData $subject, array $publicIds, ?string $organisationId): array
        {
            return [];
        }
    });

    if ($change === 'none') {
        expect(eraseMeasured()[1])->toBeLessThan(MAX_ERASURE_PEAK_BYTES);

        return;
    }

    expect(fn () => eraseMeasured())->toThrow(LogicException::class, 'under legal hold')
        ->and(DB::table('activity_log')->where('description', 'ada@example.test imported a file')->count())->toBe(OVERSIZED_ROWS);
})->with(['none', 'updated', 'deleted']);

it('fills a page up to the byte limit and gives a larger row its own page', function (): void {
    // Multibyte text: the limit counts bytes, not characters.
    $insert = fn (int $bytes): int => insertSizedActivity(0, ['properties' => null, 'attribute_changes' => json_encode(str_repeat('é', intdiv($bytes - 2, 2)), JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE)]);
    $half = intdiv(ActivityPageService::maxBytes(), 2);
    $ids = array_map($insert, [$half, $half, 2, ActivityPageService::maxBytes() + 2, 2, 2]);
    $query = DB::table('activity_log');

    expect(iterator_to_array(ActivityPageService::idPages($query, ['properties', 'attribute_changes']), false))->toBe([
        [$ids[0], $ids[1]], [$ids[2]], [$ids[3]], [$ids[4], $ids[5]],
    ])->and($query->columns)->toBeNull();
});

it('counts every byte of a page, also after the first page', function (): void {
    $half = intdiv(ActivityPageService::maxBytes(), 2);
    $ids = array_map(
        fn (int $bytes): int => insertSizedActivity(0, ['properties' => json_encode(str_repeat('x', $bytes - 2), JSON_THROW_ON_ERROR)]),
        [$half, $half + 1, $half - 1, $half, $half + 1],
    );

    expect(iterator_to_array(ActivityPageService::idPages(DB::table('activity_log'), ['properties']), false))->toBe([
        [$ids[0]], [$ids[1], $ids[2]], [$ids[3]], [$ids[4]],
    ])->and(ActivityPageService::maxBytes())->toBe(8_388_608)
        ->and(ActivityPageService::maxRows())->toBe(1000);
});

it('limits a page of small rows by count and keeps the filter of the query', function (): void {
    $row = fn (int $rowNumber): array => ['public_id' => (string) Str::uuid7(), 'description' => 'x', 'log_name' => $rowNumber === 1 ? 'other' : 'default', 'created_at' => now('UTC')];

    foreach (array_chunk(range(1, ActivityPageService::maxRows() + 2), 200) as $rowNumbers) {
        DB::table('activity_log')->insert(array_map($row, $rowNumbers));
    }

    $ids = DB::table('activity_log')->where('log_name', 'default')->orderBy('id')->pluck('id')->all();
    $pages = iterator_to_array(ActivityPageService::idPages(DB::table('activity_log')->where('log_name', 'default'), ['description', 'properties']), false);

    expect($pages)->toBe([array_slice($ids, 0, ActivityPageService::maxRows()), [end($ids)]])
        ->and(iterator_to_array(ActivityPageService::idPages(DB::table('activity_log')->where('log_name', 'none'), ['description'])))->toBe([]);
});
