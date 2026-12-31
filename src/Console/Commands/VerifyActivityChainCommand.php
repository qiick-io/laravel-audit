<?php

declare(strict_types=1);

namespace Qiick\Audit\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Qiick\Audit\Services\ActivityChainService;

/**
 * Verifies every hash chain end to end (ActivityChainService::verify()) and
 * exits 1 on the first break of any chain, so a monitor or a deploy can alert
 * on it. It exits 2 when the chains verify but an evidence initialisation
 * awaits review. Unsealed rows the hourly seal missed are warnings.
 *
 * @internal The command name `audit:verify` is the public surface, not the class.
 */
final class VerifyActivityChainCommand extends Command
{
    /** The chains verify, but an evidence initialisation awaits a reviewed acknowledgement. */
    public const int PENDING_INITIALISATION = self::INVALID;

    protected $signature = 'audit:verify {--json : Output a machine-readable verification report}';

    protected $description = 'Verify the activity hash chains end to end';

    public function handle(ActivityChainService $chain, ConfigRepository $config): int
    {
        $report = $chain->verify($config);
        // Gaps awaiting review are a separate category from breaks, and both fail verification.
        $status = $report['breaks'] === [] && $report['reviews'] === [] ? self::SUCCESS : self::FAILURE;

        if ($status === self::SUCCESS && self::hasPendingInitialisation($report['initialisations'])) {
            $status = self::PENDING_INITIALISATION;
        }

        if ($this->option('json')) {
            $this->output->writeln(json_encode([...$report, 'breaks' => (object) $report['breaks'], 'reviews' => (object) $report['reviews'], 'initialisations' => (object) $report['initialisations'], 'starts' => (object) $report['starts']], JSON_THROW_ON_ERROR));

            return $status;
        }

        foreach ($report['warnings'] as $warning) {
            $this->warn($warning);
        }

        foreach ($report['breaks'] as $chainName => $break) {
            $this->error("chain {$chainName}: {$break}");
        }

        foreach ($report['reviews'] as $chainName => $gaps) {
            foreach ($gaps as $gap) {
                $hint = $gap['predates_retention_floors'] ? ' (predates every retention floor)' : '';
                $this->error("chain {$chainName}: historical gap at seal positions {$gap['first_position']}-{$gap['last_position']} awaits review{$hint}");
            }
        }

        $this->info("Verified {$report['verified']} rows; {$report['gaps']} gaps consistent with retention; {$report['historical_gaps']} historical gaps.");

        return $status;
    }

    /** @param array<string, list<array{is_acknowledged: bool}>> $initialisations */
    private static function hasPendingInitialisation(array $initialisations): bool
    {
        foreach ($initialisations as $records) {
            foreach ($records as $record) {
                if (! $record['is_acknowledged']) {
                    return true;
                }
            }
        }

        return false;
    }
}
