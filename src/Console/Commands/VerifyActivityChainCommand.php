<?php

declare(strict_types=1);

namespace Qiick\Audit\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Qiick\Audit\Services\ActivityChainService;

/**
 * Verifies every hash chain end to end (ActivityChainService::verify()) and
 * exits non-zero on the first break of any chain, so a monitor or a deploy
 * can alert on it. Unsealed rows the hourly seal missed are warnings.
 *
 * @internal The command name `audit:verify` is the public surface, not the class.
 */
final class VerifyActivityChainCommand extends Command
{
    protected $signature = 'audit:verify';

    protected $description = 'Verify the activity hash chains end to end';

    public function handle(ActivityChainService $chain, ConfigRepository $config): int
    {
        $report = $chain->verify($config);

        foreach ($report['warnings'] as $warning) {
            $this->warn($warning);
        }

        foreach ($report['breaks'] as $chainName => $break) {
            $this->error("chain {$chainName}: {$break}");
        }

        $this->info("Verified {$report['verified']} rows; {$report['gaps']} gaps left by the retention prune.");

        return $report['breaks'] === [] ? self::SUCCESS : self::FAILURE;
    }
}
