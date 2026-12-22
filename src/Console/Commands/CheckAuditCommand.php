<?php

declare(strict_types=1);

namespace Qiick\Audit\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Qiick\Audit\Services\AuditReadinessService;

/** @internal Exposes the package readiness checks to deployment scripts. */
final class CheckAuditCommand extends Command
{
    protected $signature = 'audit:check {--quick : Skip scanning stored hash formats}';

    protected $description = 'Check the audit package for deployment';

    public function handle(ConfigRepository $config, AuditReadinessService $readiness): int
    {
        $isQuick = $this->option('quick') === true;
        $result = $readiness->check($config, $isQuick);

        if (! $result->isReady) {
            foreach ($result->problems as $problem) {
                $this->error($problem);
            }

            return self::FAILURE;
        }

        $this->info($isQuick
            ? 'Audit configuration, table schema and retention lock are ready.'
            : 'Audit configuration and table are ready.');

        return self::SUCCESS;
    }
}
