<?php

declare(strict_types=1);

namespace Qiick\Audit\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Contracts\Cache\LockTimeoutException;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use InvalidArgumentException;
use Qiick\Audit\Services\RetentionPurgeService;

/**
 * @internal The command name `audit:prune` is the public surface, not the class.
 */
final class PruneActivityLogCommand extends Command
{
    protected $signature = 'audit:prune {--dry-run : Preview deletion counts and unmet caps without deleting rows}';

    protected $description = 'Apply activity log age limits and row caps within the retention floors';

    public function handle(ConfigRepository $config): int
    {
        $isDryRun = $this->option('dry-run') === true;

        try {
            $purger = RetentionPurgeService::fromConfig($config);
            $deletedRows = $purger->purge($purger->retentionDays, isDryRun: $isDryRun);
        } catch (InvalidArgumentException|LockTimeoutException $failure) {
            $this->error($failure->getMessage());

            return self::FAILURE;
        }

        $verb = $isDryRun ? 'Would purge' : 'Purged';

        $this->info("{$verb} {$deletedRows->generalRows} general rows and {$deletedRows->securityRows} security rows.");

        if ($deletedRows->clearedContextRows > 0) {
            $verb = $isDryRun ? 'Would clear' : 'Cleared';

            $this->info("{$verb} the identifying context of {$deletedRows->clearedContextRows} expired rows that keep_latest keeps.");
        }

        if ($deletedRows->hasRemainingWork) {
            $this->warn('The retention run budget was reached. Eligible work may remain for the next run.');
        }

        foreach ($deletedRows->unmetCaps as $warning) {
            $scope = $warning->logName === null ? 'The activity table' : "Log {$warning->logName}";
            $status = $isDryRun ? 'would remain' : 'remains';

            $this->warn("{$scope} {$status} above its cap by {$warning->excessRows} rows (cap {$warning->maxRows}). Review the run budget, legal holds and keep_latest, or explicitly lower audit.retention_days and the applicable general max_age_days.");
        }

        foreach ($deletedRows->failedChains as $chain) {
            $this->error("Skipped audit chain {$chain} because verification failed. Run audit:verify for findings.");
        }

        return $deletedRows->failedChains === [] ? self::SUCCESS : self::FAILURE;
    }
}
