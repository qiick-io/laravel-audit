<?php

declare(strict_types=1);

namespace Qiick\Audit\Console\Commands;

use Qiick\Audit\Actions\CleanActivityLogAction;
use Spatie\Activitylog\Commands\CleanActivitylogCommand as SpatieCleanActivityLogCommand;
use Spatie\Activitylog\Support\Config;

/** @internal Adds the retention budget outcome to Spatie's existing command. */
class CleanActivityLogCommand extends SpatieCleanActivityLogCommand
{
    public function handle(): int
    {
        if (! $this->confirmToProceed()) {
            return self::FAILURE;
        }

        $this->comment('Cleaning activity log...');

        $maxAgeInDays = filter_var(
            $this->option('days') ?? config('activitylog.clean_after_days'),
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 1]],
        );

        if ($maxAgeInDays === false) {
            $this->error('The days option must be a positive integer.');

            return self::FAILURE;
        }

        // The package boot check requires the configured action to extend this action.
        /** @var CleanActivityLogAction $action */
        $action = Config::cleanActivityLogAction();
        $logName = $this->argument('log');
        $result = $action->executeWithResult($maxAgeInDays, is_string($logName) ? $logName : null);
        $amountDeleted = $result->generalRows + $result->securityRows;
        $this->info("Deleted {$amountDeleted} record(s) from the activity log.");

        if ($result->clearedContextRows > 0) {
            $this->info("Cleared the identifying context of {$result->clearedContextRows} expired record(s) that keep_latest keeps.");
        }

        if ($result->hasRemainingWork) {
            $this->warn('The retention run budget was reached. Eligible work may remain for the next run.');
        }

        if ($result->failedChains !== []) {
            foreach ($result->failedChains as $chain) {
                $this->error("Skipped audit chain {$chain} because verification failed. Run audit:verify for findings.");
            }

            return self::FAILURE;
        }

        $this->comment('All done!');

        return self::SUCCESS;
    }
}
