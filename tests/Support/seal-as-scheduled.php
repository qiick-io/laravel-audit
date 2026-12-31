<?php

declare(strict_types=1);

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\DB;
use Qiick\Audit\Services\ActivityChainService;

/**
 * Fixtures backdate entries. The hourly seal would have started each of their
 * chains soon after its oldest entry, so seal there first, then at the current
 * time. A first seal long after the entries awaits review (see the chain tests).
 */
function sealAsScheduled(): int
{
    $now = Carbon::now('UTC');
    $sealed = 0;

    try {
        while (true) {
            $oldest = DB::table('activity_log')->whereNull('content_hash')
                ->where('created_at', '<', $now->copy()->subMinutes(ActivityChainService::UNSEALED_WARNING_MINUTES)->format('Y-m-d H:i:s'))
                ->whereNotExists(fn ($checkpoint) => $checkpoint->from(ActivityChainService::EVIDENCE_TABLE)->where('first_position', 0)
                    ->whereColumn(ActivityChainService::EVIDENCE_TABLE.'.chain_partition', 'activity_log.chain_partition'))
                ->min('created_at');

            if ($oldest === null) {
                break;
            }

            Carbon::setTestNow(Carbon::parse((string) $oldest, 'UTC')->addMinutes(ActivityChainService::SEAL_DELAY_MINUTES + 1));
            $sealedThen = app(ActivityChainService::class)->seal()['sealed'];
            $sealed += $sealedThen;

            if ($sealedThen === 0) {
                break;
            }
        }
    } finally {
        Carbon::setTestNow($now);
    }

    return $sealed + app(ActivityChainService::class)->seal()['sealed'];
}
