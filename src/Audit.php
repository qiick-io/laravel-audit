<?php

declare(strict_types=1);

namespace Qiick\Audit;

use Closure;
use DateTimeInterface;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Str;
use InvalidArgumentException;
use LogicException;
use Qiick\Audit\Actions\ClearExpiredContextAction;
use Qiick\Audit\Actions\RecordErasureAction;
use Qiick\Audit\Data\AuditReadinessData;
use Qiick\Audit\Data\RetentionPolicyData;
use Qiick\Audit\Data\RetentionPurgeResultData;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\ActivityChainService;
use Qiick\Audit\Services\AuditConfigService;
use Qiick\Audit\Services\AuditReadinessService;
use Qiick\Audit\Services\RetentionPurgeService;

/**
 * Helpers for products that log through Spatie's `activity()`.
 *
 * @api
 */
final class Audit
{
    /**
     * Place or extend a legal hold on sealed activity rows in one transaction.
     *
     * @param  list<string>  $publicIds  Activity UUIDs the product authorised for the hold
     */
    public static function placeLegalHold(array $publicIds, DateTimeInterface $until): void
    {
        ActivityChainService::placeLegalHold($publicIds, $until);
    }

    /** Acknowledge one inventoried gap after a trusted operator checks the archive. */
    public static function acknowledgeHistoricalGap(?string $organisationId, int $firstPosition, string $reason, Model $reviewer): void
    {
        ActivityChainService::acknowledgeHistoricalGap($organisationId, $firstPosition, $reason, $reviewer);
    }

    /**
     * Acknowledge the listed inventoried gaps of one chain in one reviewed step.
     *
     * @param  list<int>  $firstPositions
     */
    public static function acknowledgeHistoricalGaps(?string $organisationId, array $firstPositions, string $reason, Model $reviewer): void
    {
        ActivityChainService::acknowledgeHistoricalGaps($organisationId, $firstPositions, $reason, $reviewer);
    }

    /** Acknowledge one evidence initialisation listed by `audit:verify --json` after a trusted operator reviews the chain. */
    public static function acknowledgeChainInitialisation(?string $organisationId, int $sequence, string $reason, Model $reviewer): void
    {
        ActivityChainService::acknowledgeChainInitialisation($organisationId, $sequence, $reason, $reviewer);
    }

    /** Acknowledge a migration-recorded break after a trusted operator preserves and reviews the evidence. */
    public static function acknowledgeHistoricalBreak(?string $organisationId, int $position, string $reason, Model $reviewer): void
    {
        ActivityChainService::acknowledgeHistoricalBreak($organisationId, $position, $reason, $reviewer);
    }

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

    /**
     * Run a product's own purge step, or the entry that records its result,
     * with the database limits of the purge (`audit.prune.lock_timeout_seconds`
     * and `statement_timeout_seconds`). They apply to statements on the activity
     * table only. A statement that reaches one throws its QueryException. The
     * work bounds its own total time.
     *
     * @template TResult
     *
     * @param  Closure(): TResult  $work
     * @return TResult
     */
    public static function withStatementLimits(Closure $work): mixed
    {
        return RetentionPurgeService::statementLimits(config())->run($work);
    }

    /**
     * Remove properties from one batch of old entries, for personal data that
     * `audit.retention.context_keys` cannot describe because it applies to every
     * entry. **This cannot be undone.** Each change is recorded in the audit
     * chain, so audit:verify accepts it.
     *
     * The conditions of `$expired` are checked again under a row lock. Entries
     * under a legal hold, erasure proofs and entries younger than
     * `audit.security_retention_days` are never changed, whatever it selects.
     *
     * @param  Builder  $expired  only its where conditions count
     * @param  list<int|string>  $ids  the batch, read with the same conditions
     * @param  list<string>  $contextKeys  top-level keys of `properties`
     * @return int the number of entries changed
     */
    public static function clearExpiredContext(Builder $expired, array $ids, array $contextKeys): int
    {
        $action = new ClearExpiredContextAction(config(), RetentionPurgeService::contextKeys($contextKeys, 'The context keys'));
        $activity = Activity::newConfiguredModel();
        // A chain awaiting review stays unchanged, as in the scheduled purge.
        $blocked = array_keys(ActivityChainService::blockedPartitions($activity->getConnection(), $activity->getTable()));

        return $action->execute(RetentionPurgeService::fromConfig(config())->clearableRows($expired)->whereNotIn('chain_partition', $blocked), $ids);
    }

    /**
     * Record that the product itself removed personal data from these entries,
     * so audit:verify accepts the change. Call it after the update, in the same
     * transaction. It marks the entries as anonymised, deletes their personal
     * salts and writes the signed proof of their content.
     *
     * Not needed for AuditEraser::erase(), which does this for a replacement
     * anonymiser too, nor for ActivityAnonymiser::anonymiseBatch().
     *
     * @param  list<string>  $publicIds  `public_id` of every changed entry
     *
     * @throws LogicException outside a transaction, or when an entry does not exist, is under a legal hold or is a proof itself
     */
    public static function recordErasure(array $publicIds): void
    {
        new RecordErasureAction(config())->execute($publicIds);
    }

    /** The validated `audit.erasure_tombstone`: what erasure writes in place of a personal value. */
    public static function erasureTombstone(): string
    {
        return AuditConfigService::erasureTombstone(config());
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
