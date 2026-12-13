<?php

declare(strict_types=1);

namespace Qiick\Audit\Console\Commands;

use Illuminate\Console\Command;
use Qiick\Audit\Services\ActivityChainService;

/**
 * Links the rows written since the last run into their hash chains
 * (ActivityChainService). Scheduled hourly by the provider; a row is linked
 * once it is older than ActivityChainService::SEAL_DELAY_MINUTES.
 *
 * @internal The command name `audit:seal` is the public surface, not the class.
 */
final class SealActivityChainCommand extends Command
{
    protected $signature = 'audit:seal';

    protected $description = 'Link new activity rows into their hash chains';

    public function handle(ActivityChainService $chain): int
    {
        $result = $chain->seal(function (int $skipped): void {
            $this->warn("Skipped {$skipped} unauthenticated audit erasure record(s). Run audit:verify for findings.");
        });
        $this->info("Sealed {$result['sealed']} rows.");

        foreach ($result['failed_chains'] as $chainName) {
            $this->error("Cannot seal chain {$chainName}: the head failed verification. Run audit:verify for findings.");
        }

        return $result['failed_chains'] === [] ? self::SUCCESS : self::FAILURE;
    }
}
