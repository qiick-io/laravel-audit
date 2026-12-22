<?php

declare(strict_types=1);

namespace Qiick\Audit;

use Closure;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Qiick\Audit\Data\RetentionPolicyData;
use Qiick\Audit\Models\Activity;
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
