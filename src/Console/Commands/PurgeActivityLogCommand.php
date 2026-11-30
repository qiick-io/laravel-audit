<?php

declare(strict_types=1);

namespace Qiick\Audit\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use InvalidArgumentException;
use Qiick\Audit\Services\RetentionPurgeService;

/**
 * The retention purge (maintainer decision, 2026-11-23, design §10), scheduled daily by the
 * provider: two passes on `created_at`, so the two floors can never be
 * conflated (RetentionPurgeService):
 * 1. rows outside the security logs (`log_name IS NULL OR log_name NOT IN
 *    audit.security_log_names`) older than `audit.retention_days` (365);
 * 2. rows of the security logs older than `audit.security_retention_days`
 *    (730).
 *
 * @internal The command name `audit:purge` is the public surface, not the class.
 */
final class PurgeActivityLogCommand extends Command
{
    protected $signature = 'audit:purge {--dry-run : Count the rows each pass would purge without deleting them}';

    protected $description = 'Delete activity rows past their retention: 365 days, 730 for the security logs';

    public function handle(ConfigRepository $config): int
    {
        try {
            $purger = RetentionPurgeService::fromConfig($config);
        } catch (InvalidArgumentException $invalidConfiguration) {
            $this->error($invalidConfiguration->getMessage());

            return self::FAILURE;
        }

        // The general floor is the shortest age; the security pass raises it
        // to its own floor.
        $isDryRun = $this->option('dry-run') === true;
        $deletedRows = $purger->purge($purger->retentionDays, isDryRun: $isDryRun);

        $securityLogs = implode(', ', $purger->securityLogNames);
        $verb = $isDryRun ? 'Would purge' : 'Purged';

        $this->info("{$verb} {$deletedRows['general']} rows older than {$purger->retentionDays} days and {$deletedRows['security']} security log rows ({$securityLogs}) older than {$purger->securityRetentionDays} days.");

        return self::SUCCESS;
    }
}
