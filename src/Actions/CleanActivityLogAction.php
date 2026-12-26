<?php

declare(strict_types=1);

namespace Qiick\Audit\Actions;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Qiick\Audit\Data\RetentionPurgeResultData;
use Qiick\Audit\Services\RetentionPurgeService;
use Spatie\Activitylog\Actions\CleanActivityLogAction as SpatieCleanActivityLogAction;

/**
 * Spatie's clean action, configured as `activitylog.actions.clean_log`, so
 * Spatie's activitylog:clean goes through the full retention policy.
 * Spatie's command takes one cutoff: on its own, a product
 * that still schedules it would delete the security log after 365 days, or
 * after one with `--days=1`. Here the cutoff only lengthens the log's
 * configured retention.
 *
 * @api A product may extend it; boot fails unless the configured action does.
 *       execute() is final: a subclass cannot route around the floors or the
 *       legal hold.
 */
class CleanActivityLogAction extends SpatieCleanActivityLogAction
{
    final public function execute(int $maxAgeInDays, ?string $logName = null): int
    {
        $deletedRows = $this->executeWithResult($maxAgeInDays, $logName);

        return $deletedRows->generalRows + $deletedRows->securityRows;
    }

    /**
     * Preserve Spatie's integer contract while exposing the bounded run to the command.
     *
     * @internal
     */
    final public function executeWithResult(int $maxAgeInDays, ?string $logName = null): RetentionPurgeResultData
    {
        return RetentionPurgeService::fromConfig(app(ConfigRepository::class))->purge($maxAgeInDays, $logName);
    }
}
