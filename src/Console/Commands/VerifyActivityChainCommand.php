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
    protected $signature = 'audit:verify {--json : Output a machine-readable verification report}';

    protected $description = 'Verify the activity hash chains end to end';

    public function handle(ActivityChainService $chain, ConfigRepository $config): int
    {
        $report = $chain->verify($config);

        if ($this->option('json')) {
            $this->output->writeln(json_encode([...$report, 'breaks' => (object) $report['breaks']], JSON_THROW_ON_ERROR));

            return $report['breaks'] === [] ? self::SUCCESS : self::FAILURE;
        }

        foreach ($report['warnings'] as $warning) {
            $this->warn($warning);
        }

        foreach ($report['breaks'] as $chainName => $break) {
            $this->error("chain {$chainName}: {$break}");
        }

        $this->info("Verified {$report['verified']} rows; {$report['gaps']} gaps consistent with retention.");

        return $report['breaks'] === [] ? self::SUCCESS : self::FAILURE;
    }
}
