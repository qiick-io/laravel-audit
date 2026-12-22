<?php

declare(strict_types=1);

namespace Qiick\Audit;

use Closure;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Qiick\Audit\Data\AuditReadinessData;
use Qiick\Audit\Data\RetentionPolicyData;
use Qiick\Audit\Data\RetentionPurgeResultData;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\AuditReadinessService;
use Qiick\Audit\Services\RetentionPurgeService;

/**
 * Helpers for products that log through Spatie's `activity()`.
 *
 * @api
 */
final class Audit
{
    /** Read the effective retention settings without querying the activity table. */
    public static function retentionPolicy(?string $logName = null): RetentionPolicyData
    {
        return RetentionPurgeService::fromConfig(config())->policyFor($logName);
    }

    /** Run or preview one bounded retention purge using the product's policy. */
    public static function prune(bool $isDryRun = false): RetentionPurgeResultData
    {
        $purger = RetentionPurgeService::fromConfig(config());

        return $purger->purge($purger->retentionDays, isDryRun: $isDryRun);
    }

    /** Check settings-page readiness without scanning stored hashes. */
    public static function readiness(): AuditReadinessData
    {
        return app(AuditReadinessService::class)->check(config(), isQuick: true);
    }

    /**
     * The explicit organisation of a row:
     * `activity()->tap(Audit::inOrganisation($uuid))->log(...)`. It wins over
     * the OrganisationResolverContract; properties never set the column (A3).
     *
     * @return Closure(Activity): void
     */
    public static function inOrganisation(string $organisationId): Closure
    {
        if (! Str::isUuid($organisationId)) {
            throw new InvalidArgumentException('organisation_id must be a UUID.');
        }

        $organisationId = strtolower($organisationId);

        return function (Activity $activity) use ($organisationId): void {
            $activity->organisation_id = $organisationId;
        };
    }
}
