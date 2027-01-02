<?php

declare(strict_types=1);

use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Data\AnonymisationReportData;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Erasure\ErasureReport;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\ActivityPageService;
use Qiick\Audit\Services\RetentionPurgeService;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;
use Qiick\Audit\Tests\Support\PurgeClock;

/*
 * Growing audit collections are read in keyset pages. These tests shrink the
 * page size so a decisive row sits past the first page, and they refuse any
 * query that still loads the whole set.
 */

uses(DatabaseMigrations::class);

const BOUNDED_PAGE_SIZE = 2;
const ORGANISATION_PAGE_A = '0193a3b0-7c1d-7000-8000-0000000000a1';
const ORGANISATION_PAGE_B = '0193a3b0-7c1d-7000-8000-0000000000b2';
const ORGANISATION_PAGE_C = '0193a3b0-7c1d-7000-8000-0000000000c3';

beforeEach(function (): void {
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
    config()->set('audit.retention.keep_latest', 0);
    ActivityPageService::overrideMaxRowsForTests(BOUNDED_PAGE_SIZE);
    PurgeClock::reset();
});

afterEach(function (): void {
    ActivityPageService::overrideMaxRowsForTests(null);
});

/** @param  array<string, mixed>  $attributes */
function boundedActivity(array $attributes = []): int
{
    return (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'log_name' => 'default',
        'event' => 'updated',
        'description' => 'ada@example.test signed in',
        'created_at' => now('UTC')->subDays(800),
        ...$attributes,
    ]);
}

function bindPagingReplacementAnonymiser(bool $changesHeldRow, ?int $changedHeldId = null): void
{
    app()->instance(AuditAnonymiserContract::class, new class($changesHeldRow, $changedHeldId) implements AuditAnonymiserContract
    {
        public function __construct(private readonly bool $changesHeldRow, private readonly ?int $changedHeldId) {}

        public function anonymise(ErasureSubjectData $subject): AnonymisationReportData
        {
            return new AnonymisationReportData(0);
        }

        public function anonymiseForErasure(Activity $activityModel, ErasureSubjectData $subject, array $publicIds, ?string $organisationId, string $mode, bool $isDryRun): ErasureReport
        {
            if (! $isDryRun) {
                $rows = DB::table('activity_log')->where('is_erasure_record', false);

                if ($this->changedHeldId !== null) {
                    DB::table('activity_log')->where('id', $this->changedHeldId)->update(['description' => 'scrubbed', 'anonymised_at' => now('UTC')]);
                    $rows->where(function ($query): void {
                        $query->whereNull('retain_until')->orWhere('retain_until', '<=', now('UTC'));
                    });
                } elseif (! $this->changesHeldRow) {
                    $rows->where(function ($query): void {
                        $query->whereNull('retain_until')->orWhere('retain_until', '<=', now('UTC'));
                    });
                }

                $rows->update(['description' => 'scrubbed', 'anonymised_at' => now('UTC')]);

                if (! $this->changesHeldRow) {
                    DB::table('activity_log')->insert([
                        'public_id' => (string) Str::uuid7(),
                        'log_name' => 'default',
                        'event' => 'updated',
                        'description' => 'created during erasure',
                        'personal_salt' => str_repeat('a', 32),
                        'anonymised_at' => now('UTC'),
                        'created_at' => now('UTC'),
                    ]);
                }
            }

            return new ErasureReport('qiick/laravel-audit', $mode, $isDryRun, []);
        }

        public function ownedRowsForExport(Activity $activityModel, ErasureSubjectData $subject, array $publicIds, ?string $organisationId): array
        {
            return [];
        }
    });
    app()->forgetInstance(AuditEraser::class);
}

/** @param  list<string>  $unbounded */
function listenForUnboundedSelects(array &$unbounded): void
{
    DB::listen(function (QueryExecuted $query) use (&$unbounded): void {
        $sql = strtolower($query->sql);

        if (! str_starts_with($sql, 'select')) {
            return;
        }

        $readsEraseSetIds = str_contains($sql, 'activity_log')
            && (str_contains($sql, 'retain_until') || str_contains($sql, 'anonymised_at'))
            && ! str_contains($sql, 'public_id')
            && ! str_contains($sql, 'distinct');
        $readsGrowingSet = str_contains($sql, 'distinct')
            || (str_contains($sql, 'retain_until') && str_contains($sql, 'activity_log') && ! $readsEraseSetIds)
            || (str_contains($sql, 'anonymised_at') && str_contains($sql, 'activity_log') && str_contains($sql, 'public_id'));

        if ($readsGrowingSet && ! str_contains($sql, 'limit') && ! str_contains($sql, 'count(') && ! str_contains($sql, 'exists') && ! str_contains($sql, 'max(')) {
            $unbounded[] = $query->sql;
        }
    });
}

it('pages distinct values and keeps a null log name in engine order', function (): void {
    boundedActivity(['log_name' => 'alpha']);
    boundedActivity(['log_name' => 'beta']);
    boundedActivity(['log_name' => 'gamma']);
    boundedActivity(['log_name' => null]);

    $pages = iterator_to_array(ActivityPageService::distinctPages(DB::table('activity_log'), 'log_name'), false);
    $expectedPages = DB::connection()->getDriverName() === 'pgsql'
        ? [['alpha', 'beta'], ['gamma'], [null]]
        : [[null], ['alpha', 'beta'], ['gamma']];

    expect($pages)->toBe($expectedPages)
        ->and(max(array_map(count(...), $pages)))->toBeLessThanOrEqual(BOUNDED_PAGE_SIZE);
});

it('pages distinct values without inventing a null name', function (): void {
    boundedActivity(['log_name' => 'alpha']);
    boundedActivity(['log_name' => 'beta']);
    boundedActivity(['log_name' => 'gamma']);

    $pages = iterator_to_array(ActivityPageService::distinctPages(DB::table('activity_log'), 'log_name'), false);

    expect($pages)->toBe([['alpha', 'beta'], ['gamma']]);
});

it('rejects a page size below one row', function (): void {
    expect(fn () => ActivityPageService::overrideMaxRowsForTests(0))
        ->toThrow(InvalidArgumentException::class, 'A page holds at least one row.');
});

it('accepts a page of one row and restores the production size afterwards', function (): void {
    ActivityPageService::overrideMaxRowsForTests(1);

    expect(ActivityPageService::maxRows())->toBe(1);

    ActivityPageService::overrideMaxRowsForTests(null);

    expect(ActivityPageService::maxRows())->toBe(1000);
});

it('reads a bound test page size and rejects a bound size below one row', function (): void {
    ActivityPageService::overrideMaxRowsForTests(null);
    app()->instance(ActivityPageService::class.'.maxRows', 2);

    expect(ActivityPageService::maxRows())->toBe(2);

    app()->instance(ActivityPageService::class.'.maxRows', 0);

    expect(fn () => ActivityPageService::maxRows())
        ->toThrow(InvalidArgumentException::class, 'A page holds at least one row.');

    app()->forgetInstance(ActivityPageService::class.'.maxRows');

    expect(ActivityPageService::maxRows())->toBe(1000);
});

it('drops the held-row snapshot after a product anonymiser run', function (): void {
    boundedActivity(['causer_type' => AuthenticatableRecord::class, 'causer_id' => '42']);
    bindPagingReplacementAnonymiser(changesHeldRow: false);

    app(AuditEraser::class)->erase('42', (string) Str::uuid(), AuditEraser::ANONYMISE);
    app(AuditEraser::class)->erase('42', (string) Str::uuid(), AuditEraser::ANONYMISE);

    expect(fn () => DB::table('audit_erasure_held_digests')->count())->toThrow(QueryException::class);
});

it('replaces a leftover held-row snapshot before a product anonymiser run', function (): void {
    boundedActivity(['causer_type' => AuthenticatableRecord::class, 'causer_id' => '42']);
    bindPagingReplacementAnonymiser(changesHeldRow: false);
    DB::statement('create temporary table audit_erasure_held_digests (id bigint primary key, digest varchar(64) not null)');

    app(AuditEraser::class)->erase('42', (string) Str::uuid(), AuditEraser::ANONYMISE);

    expect(fn () => DB::table('audit_erasure_held_digests')->count())->toThrow(QueryException::class);
});

it('verifies every held-row digest page when holds span more than one page', function (): void {
    boundedActivity(['retain_until' => now('UTC')->addDay(), 'description' => 'held first']);
    boundedActivity(['retain_until' => now('UTC')->addDay(), 'description' => 'held second']);
    boundedActivity(['retain_until' => now('UTC')->addDay(), 'description' => 'held last']);
    bindPagingReplacementAnonymiser(changesHeldRow: false);
    $digestPageQueries = [];
    DB::listen(function (QueryExecuted $query) use (&$digestPageQueries): void {
        $sql = strtolower($query->sql);

        if (str_starts_with($sql, 'select') && str_contains($sql, 'audit_erasure_held_digests')) {
            $digestPageQueries[] = $sql;
        }
    });

    app(AuditEraser::class)->erase('42', (string) Str::uuid(), AuditEraser::ANONYMISE);

    expect($digestPageQueries)->toHaveCount(2)
        ->and(collect($digestPageQueries)->every(fn (string $sql): bool => str_contains($sql, 'limit')))->toBeTrue()
        ->and(collect($digestPageQueries)->contains(fn (string $sql): bool => str_contains($sql, '>')))->toBeTrue()
        ->and(DB::table('activity_log')->where('description', 'like', 'held %')->whereNull('anonymised_at')->count())->toBe(3);
});

it('still detects a held row changed past the first snapshot page', function (): void {
    $firstHeld = boundedActivity(['retain_until' => now('UTC')->addDay(), 'description' => 'held first']);
    boundedActivity(['retain_until' => now('UTC')->addDay(), 'description' => 'held second']);
    $heldPastFirstPage = boundedActivity(['retain_until' => now('UTC')->addDay(), 'description' => 'held last']);
    bindPagingReplacementAnonymiser(changesHeldRow: false, changedHeldId: $heldPastFirstPage);
    $digestPageQueries = [];
    DB::listen(function (QueryExecuted $query) use (&$digestPageQueries): void {
        $sql = strtolower($query->sql);

        if (str_starts_with($sql, 'select') && str_contains($sql, 'audit_erasure_held_digests')) {
            $digestPageQueries[] = $sql;
        }
    });

    expect(ActivityPageService::maxRows())->toBe(BOUNDED_PAGE_SIZE)
        ->and(fn () => app(AuditEraser::class)->erase('42', (string) Str::uuid(), AuditEraser::ANONYMISE))
        ->toThrow(LogicException::class, 'The audit anonymiser changed or deleted a row under legal hold: the erasure was rolled back.')
        ->and(DB::table('activity_log')->where('id', $firstHeld)->value('description'))->toBe('held first')
        ->and(DB::table('activity_log')->where('id', $heldPastFirstPage)->value('description'))->toBe('held last')
        ->and($digestPageQueries)->toHaveCount(2)
        ->and(collect($digestPageQueries)->every(fn (string $sql): bool => str_contains($sql, 'limit')))->toBeTrue()
        ->and(collect($digestPageQueries)->contains(fn (string $sql): bool => str_contains($sql, '>') || str_contains($sql, 'id >')))->toBeTrue();
});

it('does not treat another organisation hold as part of a scoped replacement check', function (): void {
    $otherOrganisation = '0193a3b0-7c1d-7000-8000-0000000000d4';
    boundedActivity([
        'organisation_id' => ORGANISATION_PAGE_A,
        'chain_key' => ORGANISATION_PAGE_A,
        'causer_type' => AuthenticatableRecord::class,
        'causer_id' => '42',
    ]);
    $otherHeld = boundedActivity([
        'organisation_id' => $otherOrganisation,
        'chain_key' => $otherOrganisation,
        'retain_until' => now('UTC')->addDay(),
        'description' => 'other organisation hold',
    ]);
    bindPagingReplacementAnonymiser(changesHeldRow: true);

    app(AuditEraser::class)->erase('42', (string) Str::uuid(), AuditEraser::ANONYMISE, organisationId: ORGANISATION_PAGE_A);

    expect(DB::table('activity_log')->where('id', $otherHeld)->value('description'))->toBe('scrubbed');
});

it('still rolls back when the scoped organisation hold is changed past the first page', function (): void {
    boundedActivity([
        'organisation_id' => ORGANISATION_PAGE_A,
        'chain_key' => ORGANISATION_PAGE_A,
        'retain_until' => now('UTC')->addDay(),
        'description' => 'org hold first',
    ]);
    boundedActivity([
        'organisation_id' => ORGANISATION_PAGE_A,
        'chain_key' => ORGANISATION_PAGE_A,
        'retain_until' => now('UTC')->addDay(),
        'description' => 'org hold second',
    ]);
    $heldPastFirstPage = boundedActivity([
        'organisation_id' => ORGANISATION_PAGE_A,
        'chain_key' => ORGANISATION_PAGE_A,
        'retain_until' => now('UTC')->addDay(),
        'description' => 'org hold last',
    ]);
    bindPagingReplacementAnonymiser(changesHeldRow: false, changedHeldId: $heldPastFirstPage);

    expect(fn () => app(AuditEraser::class)->erase('42', (string) Str::uuid(), AuditEraser::ANONYMISE, organisationId: ORGANISATION_PAGE_A))
        ->toThrow(LogicException::class, 'The audit anonymiser changed or deleted a row under legal hold: the erasure was rolled back.')
        ->and(DB::table('activity_log')->where('id', $heldPastFirstPage)->value('description'))->toBe('org hold last');
});

it('keeps the held-row snapshot inside the locked id list read before paging', function (): void {
    boundedActivity(['retain_until' => now('UTC')->addDay(), 'description' => 'held first']);
    boundedActivity(['retain_until' => now('UTC')->addDay(), 'description' => 'held second']);
    boundedActivity(['retain_until' => now('UTC')->addDay(), 'description' => 'held last']);
    $lateHold = (object) ['lateHoldId' => null];
    $hasInsertedLateHold = false;
    DB::listen(function (QueryExecuted $query) use ($lateHold, &$hasInsertedLateHold): void {
        $sql = strtolower($query->sql);

        if ($hasInsertedLateHold || ! str_starts_with($sql, 'select') || ! str_contains($sql, 'retain_until') || str_contains($sql, 'max(')) {
            return;
        }

        $hasInsertedLateHold = true;
        $lateHold->lateHoldId = boundedActivity(['retain_until' => now('UTC')->addDay(), 'description' => 'held after ceiling']);
    });
    app()->instance(AuditAnonymiserContract::class, new class($lateHold) implements AuditAnonymiserContract
    {
        public function __construct(private readonly object $lateHold) {}

        public function anonymise(ErasureSubjectData $subject): AnonymisationReportData
        {
            return new AnonymisationReportData(0);
        }

        public function anonymiseForErasure(Activity $activityModel, ErasureSubjectData $subject, array $publicIds, ?string $organisationId, string $mode, bool $isDryRun): ErasureReport
        {
            if (! $isDryRun && is_int($this->lateHold->lateHoldId)) {
                DB::table('activity_log')->where('id', $this->lateHold->lateHoldId)->update(['description' => 'scrubbed', 'anonymised_at' => now('UTC')]);
            }

            return new ErasureReport('qiick/laravel-audit', $mode, $isDryRun, []);
        }

        public function ownedRowsForExport(Activity $activityModel, ErasureSubjectData $subject, array $publicIds, ?string $organisationId): array
        {
            return [];
        }
    });
    app()->forgetInstance(AuditEraser::class);

    app(AuditEraser::class)->erase('42', (string) Str::uuid(), AuditEraser::ANONYMISE);

    expect($lateHold->lateHoldId)->toBeInt()
        ->and(DB::table('activity_log')->where('id', $lateHold->lateHoldId)->value('description'))->toBe('scrubbed')
        ->and(DB::table('activity_log')->where('description', 'like', 'held %')->whereNull('anonymised_at')->count())->toBe(3);
});

it('releases salts and records erasure for anonymised rows past the first page', function (): void {
    foreach (range(1, 3) as $rowNumber) {
        boundedActivity(['causer_type' => AuthenticatableRecord::class, 'causer_id' => '42']);
    }

    bindPagingReplacementAnonymiser(changesHeldRow: false);
    $unbounded = [];
    listenForUnboundedSelects($unbounded);

    app(AuditEraser::class)->erase('42', (string) Str::uuid(), AuditEraser::ANONYMISE);

    expect(DB::table('activity_log')->where('description', 'scrubbed')->whereNotNull('personal_salt')->exists())->toBeFalse()
        ->and(DB::table('activity_log')->where('description', 'created during erasure')->whereNotNull('personal_salt')->exists())->toBeFalse()
        ->and(DB::table('activity_log')->where('event', 'anonymised')->count())->toBe(2)
        ->and($unbounded)->toBe([]);
});

it('releases salts only for anonymised rows inside the locked id list read before paging', function (): void {
    foreach (range(1, 3) as $rowNumber) {
        boundedActivity(['causer_type' => AuthenticatableRecord::class, 'causer_id' => '42']);
    }

    bindPagingReplacementAnonymiser(changesHeldRow: false);
    $lateAnonymisedId = null;
    $hasInsertedLateAnonymised = false;
    DB::listen(function (QueryExecuted $query) use (&$lateAnonymisedId, &$hasInsertedLateAnonymised): void {
        $sql = strtolower($query->sql);

        if ($hasInsertedLateAnonymised || ! str_starts_with($sql, 'select') || ! str_contains($sql, 'anonymised_at') || str_contains($sql, 'public_id') || str_contains($sql, 'max(')) {
            return;
        }

        $hasInsertedLateAnonymised = true;
        $lateAnonymisedId = boundedActivity([
            'description' => 'created after release id list',
            'personal_salt' => str_repeat('b', 32),
            'anonymised_at' => now('UTC'),
        ]);
    });

    app(AuditEraser::class)->erase('42', (string) Str::uuid(), AuditEraser::ANONYMISE);

    expect($lateAnonymisedId)->toBeInt()
        ->and(DB::table('activity_log')->where('id', $lateAnonymisedId)->value('personal_salt'))->toBe(str_repeat('b', 32))
        ->and(DB::table('activity_log')->where('description', 'created during erasure')->whereNotNull('personal_salt')->exists())->toBeFalse();
});

it('seals and verifies every chain when partitions span more than one page', function (): void {
    foreach ([ORGANISATION_PAGE_A, ORGANISATION_PAGE_B, ORGANISATION_PAGE_C] as $organisationId) {
        boundedActivity([
            'organisation_id' => $organisationId,
            'chain_key' => $organisationId,
            'created_at' => now('UTC')->subMinutes(10),
        ]);
    }

    $unbounded = [];
    listenForUnboundedSelects($unbounded);
    $this->artisan('audit:seal')->assertSuccessful();
    $this->artisan('audit:verify')->assertSuccessful();

    expect(DB::table('activity_log')->whereNull('content_hash')->where('is_erasure_record', false)->count())->toBe(0)
        ->and($unbounded)->toBe([]);
});

it('reports a historical gap that sits past the first evidence page', function (): void {
    boundedActivity(['created_at' => now('UTC')->subDays(801), 'chain_key' => null]);
    boundedActivity(['created_at' => now('UTC')->subDays(800), 'chain_key' => null]);
    boundedActivity(['created_at' => now('UTC')->subDays(799), 'chain_key' => null]);
    boundedActivity(['created_at' => now('UTC')->subDays(798), 'chain_key' => null]);
    boundedActivity(['created_at' => now('UTC')->subDays(797), 'chain_key' => null]);
    boundedActivity(['created_at' => now('UTC')->subDays(796), 'chain_key' => null]);
    boundedActivity(['created_at' => now('UTC')->subDays(795), 'chain_key' => null]);
    $this->artisan('audit:seal')->assertSuccessful();

    $migration = require __DIR__.'/../../database/migrations/2026_12_27_000000_create_audit_chain_evidence_table.php';
    $migration->down();
    $ids = DB::table('activity_log')->orderBy('id')->pluck('id')->all();
    DB::table('activity_log')->whereIn('id', [$ids[1], $ids[3], $ids[5]])->delete();
    $migration->up();

    expect(DB::table('audit_chain_evidence')->where('kind', 'historical-gap')->count())->toBe(3);

    $report = Artisan::call('audit:verify');
    $output = Artisan::output();

    expect($report)->toBe(1)
        ->and($output)->toContain('3 historical gaps');
});

it('purges a log whose name sits past the first distinct-name page', function (): void {
    boundedActivity(['log_name' => 'alpha']);
    boundedActivity(['log_name' => 'beta']);
    $decisive = boundedActivity(['log_name' => 'zeta']);
    $unbounded = [];
    listenForUnboundedSelects($unbounded);

    $result = RetentionPurgeService::fromConfig(config())->purge(365);

    expect($result->generalRows)->toBe(3)
        ->and(DB::table('activity_log')->where('id', $decisive)->exists())->toBeFalse()
        ->and($unbounded)->toBe([]);
});
