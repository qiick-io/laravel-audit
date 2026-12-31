<?php

declare(strict_types=1);

use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\Audit\Services\ActivityChainService;

/*
 * Measures the memory `audit:verify` needs for the erasure digests it keeps,
 * one per erased entry. It runs only when AUDIT_MEASURE_ERASED_ROWS names the
 * number of erased entries; docs/runbooks/audit-verification.md gives the
 * command and the results.
 */

uses(DatabaseMigrations::class);

const MEASURE_INSERT_CHUNK = 1000;
const BYTES_PER_MEBIBYTE = 1024 * 1024;

it('measures the peak memory of audit:verify for erased entries', function (): void {
    $erasedRows = (int) getenv('AUDIT_MEASURE_ERASED_ROWS');
    $publicIds = [];

    for ($inserted = 0; $inserted < $erasedRows; $inserted += MEASURE_INSERT_CHUNK) {
        $rows = [];

        for ($index = $inserted; $index < min($inserted + MEASURE_INSERT_CHUNK, $erasedRows); $index++) {
            $publicIds[] = $publicId = (string) Str::uuid7();
            $rows[] = [
                'public_id' => $publicId,
                'log_name' => 'auth',
                'event' => 'signed-in',
                'description' => 'Signed in',
                'created_at' => now('UTC'),
            ];
        }

        DB::table('activity_log')->insert($rows);
    }

    ActivityChainService::recordErasure(DB::connection(), 'activity_log', config(), $publicIds);
    unset($publicIds);

    $baseline = memory_get_usage();
    memory_reset_peak_usage();
    $exitCode = Artisan::call('audit:verify');
    $peak = memory_get_peak_usage() - $baseline;

    fwrite(STDERR, sprintf("\n%s, %d erased entries: audit:verify peak %.1f MiB above baseline\n", DB::connection()->getDriverName(), $erasedRows, $peak / BYTES_PER_MEBIBYTE));

    expect($exitCode)->toBe(0);
})->skip(fn (): bool => getenv('AUDIT_MEASURE_ERASED_ROWS') === false, 'set AUDIT_MEASURE_ERASED_ROWS to measure');
