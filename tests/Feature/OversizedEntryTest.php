<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Qiick\Audit\Audit;
use Qiick\Audit\Export\AuditExporter;
use Qiick\Audit\Services\ActivityChainService;
use Qiick\Audit\Services\ActivityPageService;
use Qiick\Audit\Services\RetentionPurgeService;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;
use Symfony\Component\Process\Process;

/*
 * Entries have no maximum size. Sealing, verifying, pruning and exporting must
 * neither exceed PHP's memory limit nor the sort buffer of MySQL because of a
 * few hundred large ones. ErasureMemoryTest covers the erasure.
 */

uses(DatabaseMigrations::class);

const LARGE_ENTRIES = 40;
const LARGE_ENTRY_BYTES = 1024 * 1024;

/** Two copies of a full page (driver buffer and rows) plus the work on one row; all entries need at least 40 MiB. */
const MAX_SCAN_PEAK_BYTES = 32 * 1024 * 1024;

const LARGE_ENTRY_USER_ID = '430000';

beforeEach(function (): void {
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
    Relation::morphMap(['user' => AuthenticatableRecord::class]);
});

afterEach(function (): void {
    Relation::morphMap([], false);
});

function insertLargeEntry(int $ageInDays = 1, int $bytes = LARGE_ENTRY_BYTES): int
{
    return (int) DB::table('activity_log')->insertGetId([
        'public_id' => (string) Str::uuid7(),
        'log_name' => 'auth',
        'event' => 'updated',
        'description' => 'Ada Lovelace changed settings',
        'properties' => json_encode(['ip' => '192.0.2.7', 'text' => str_repeat('word ', intdiv($bytes, 5))], JSON_THROW_ON_ERROR),
        'schema_version' => 2,
        'causer_type' => 'user',
        'causer_id' => LARGE_ENTRY_USER_ID,
        'created_at' => now('UTC')->subDays($ageInDays),
    ]);
}

/** @return int the peak memory of the work above the start */
function scanPeak(Closure $work): int
{
    gc_collect_cycles();
    memory_reset_peak_usage();
    $memoryBefore = memory_get_usage();
    $work();

    return memory_get_peak_usage() - $memoryBefore;
}

it('seals and verifies oversized entries within a bounded peak memory', function (): void {
    foreach (range(1, LARGE_ENTRIES) as $entry) {
        insertLargeEntry(ageInDays: 0);
    }

    // The hourly seal starts the chain soon after its entries, so the start needs no review.
    $this->travel(ActivityChainService::SEAL_DELAY_MINUTES + 1)->minutes();
    $sealPeak = scanPeak(fn () => $this->artisan('audit:seal')->assertSuccessful());
    expect(DB::table('activity_log')->whereNotNull('content_hash')->count())->toBe(LARGE_ENTRIES);

    $verifyPeak = scanPeak(fn () => $this->artisan('audit:verify')->expectsOutputToContain('Verified '.LARGE_ENTRIES.' rows')->assertSuccessful());

    expect($sealPeak)->toBeLessThan(MAX_SCAN_PEAK_BYTES)
        ->and($verifyPeak)->toBeLessThan(MAX_SCAN_PEAK_BYTES);
});

it('exports oversized entries within a bounded peak memory', function (): void {
    $ids = array_map(fn (): int => insertLargeEntry(), range(1, LARGE_ENTRIES));
    $exported = [];

    $peak = scanPeak(function () use (&$exported): void {
        foreach (app(AuditExporter::class)->export(LARGE_ENTRY_USER_ID, (string) Str::uuid7())['activity_log']['rows'] as $row) {
            $exported[] = $row['public_id'];
        }
    });

    expect($exported)->toBe(DB::table('activity_log')->whereIn('id', $ids)->orderBy('id')->pluck('public_id')->all())
        ->and($peak)->toBeLessThan(MAX_SCAN_PEAK_BYTES);
});

it('clears the expired context of oversized entries within a bounded peak memory', function (): void {
    foreach (range(1, LARGE_ENTRIES) as $entry) {
        insertLargeEntry(ageInDays: 800);
    }

    $peak = scanPeak(fn () => expect(Audit::prune()->clearedContextRows)->toBe(LARGE_ENTRIES));

    expect($peak)->toBeLessThan(MAX_SCAN_PEAK_BYTES)
        ->and(DB::table('activity_log')->where('is_erasure_record', true)->count())->toBe(1);
});

it('sorts entries larger than the sort buffer of MySQL', function (): void {
    $newer = insertLargeEntry(ageInDays: 1);
    $older = insertLargeEntry(ageInDays: 2);
    $query = DB::table('activity_log')->whereNotNull('properties')->select(['id', 'created_at']);

    expect(ActivityPageService::withoutJsonInSort($query)->orderBy('created_at')->pluck('id')->all())->toBe([$older, $newer]);
});

it('pages by another unique key in the order of that key', function (): void {
    $ids = array_map(fn (): int => insertLargeEntry(bytes: 0), range(1, 3));

    foreach ($ids as $index => $id) {
        DB::table('activity_log')->where('id', $id)->update(['chain_position' => 10 - $index]);
    }

    $rows = ActivityPageService::rows(DB::table('activity_log'), ['properties'], 'chain_position');

    expect(array_column(iterator_to_array($rows, false), 'id'))->toBe(array_reverse($ids));
});

it('releases the purge lock when a fatal error ends the process', function (): void {
    $lockDirectory = config()->string('cache.stores.file.lock_path');
    $process = new Process([PHP_BINARY, '-d', 'display_errors=stderr', dirname(__DIR__).'/Support/prune-until-fatal-error.php', $lockDirectory]);
    $process->run();

    // The purge holds the lock during the statement that fails.
    expect($process->getExitCode())->toBe(255)
        ->and($process->getOutput().$process->getErrorOutput())->toContain('Allowed memory size')
        ->and(RetentionPurgeService::retentionLock()->get())->toBeTrue();
});

it('releases a purge lock held in the transaction of the purge', function (): void {
    Schema::create('cache_locks', function ($table): void {
        $table->string('key')->primary();
        $table->string('owner');
        $table->integer('expiration');
    });
    config()->set('cache.stores.database', ['driver' => 'database', 'table' => 'cache', 'lock_table' => 'cache_locks', 'connection' => null]);
    config()->set('cache.default', 'database');
    $memoryLimit = (string) ini_set('memory_limit', '2G');
    $lock = RetentionPurgeService::retentionLock();
    expect($lock->get())->toBeTrue();
    DB::beginTransaction();
    $entry = insertLargeEntry(bytes: 0);

    try {
        RetentionPurgeService::releaseAfterFatalError(DB::connection(), $lock);

        expect(ini_get('memory_limit'))->toBe('-1')
            ->and(DB::table('cache_locks')->count())->toBe(0);
    } finally {
        ini_set('memory_limit', $memoryLimit);
        Schema::dropIfExists('cache_locks');
    }

    expect(DB::transactionLevel())->toBe(0)
        ->and(DB::table('activity_log')->where('id', $entry)->exists())->toBeFalse();
});
