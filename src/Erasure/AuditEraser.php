<?php

declare(strict_types=1);

namespace Qiick\Audit\Erasure;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\QueryException;
use Illuminate\Support\Carbon;
use Illuminate\Support\Str;
use InvalidArgumentException;
use LogicException;
use Qiick\Audit\Anonymisation\ActivityAnonymiser;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Events\SubjectErasedEvent;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\ActivityChainService;
use Qiick\Audit\Services\ActivityPageService;
use Qiick\Audit\Services\AuditCommitService;
use Qiick\Audit\Services\AuditConfigService;
use RuntimeException;
use SensitiveParameter;

/**
 * Erases a person's audit data while retaining evidence in both fleet modes.
 *
 * @api
 */
final class AuditEraser
{
    public const string DELETE = 'delete';

    public const string ANONYMISE = 'anonymise';

    public function __construct(private readonly AuditAnonymiserContract $anonymiser) {}

    /**
     * Joins the audit connection's transaction if one is open. A real run
     * dispatches SubjectErasedEvent after the outermost commit.
     *
     * @param  list<string>  $publicIds  Principal and API key public UUIDs.
     * @param  list<string>  $identifiers  Verified email addresses and recorded IP literals.
     */
    public function erase(
        #[SensitiveParameter] string $userId,
        #[SensitiveParameter] string $userPublicId,
        #[SensitiveParameter] string $mode,
        #[SensitiveParameter] array $publicIds = [],
        #[SensitiveParameter] array $identifiers = [],
        #[SensitiveParameter] ?string $organisationId = null,
        bool $dryRun = false,
    ): ErasureReport {
        if (! in_array($mode, [self::DELETE, self::ANONYMISE], true)) {
            throw new InvalidArgumentException('The erasure mode is invalid.');
        }

        $publicIds = array_map(self::uuid(...), [$userPublicId, ...$publicIds]);
        $organisationId = $organisationId === null ? null : self::uuid($organisationId);
        $tombstone = AuditConfigService::erasureTombstone(config());
        $subject = new ErasureSubjectData($this->userRefs($userId), $tombstone, $identifiers, $publicIds);
        $activityModel = Activity::newConfiguredModel();
        $connection = $activityModel->getConnection();

        try {
            return $connection->transaction(function () use ($activityModel, $connection, $subject, $publicIds, $organisationId, $mode, $dryRun): ErasureReport {
                if ($organisationId !== null && ! $connection->getSchemaBuilder()->hasColumn($activityModel->getTable(), 'organisation_id')) {
                    throw new OrganisationScopeUnsupportedException('The configured audit table cannot filter by organisation.');
                }

                // The shipped implementation locks only matching rows and releases their digests itself.
                $shouldCheckReplacement = ! $dryRun && ! ($this->anonymiser instanceof ActivityAnonymiser);
                $startedAt = Carbon::now('UTC');
                $heldRowDigests = $shouldCheckReplacement ? $this->heldRowDigests($connection, $activityModel, $organisationId) : [];
                $report = $this->anonymiser->anonymiseForErasure($activityModel, $subject, $publicIds, $organisationId, $mode, $dryRun);

                if ($shouldCheckReplacement) {
                    $this->assertHeldRowsUnchanged($connection, $activityModel, $heldRowDigests, $startedAt, $organisationId);
                    $this->releaseUnrecordedDigests($connection, $activityModel, $startedAt, $organisationId);
                }

                if (! $dryRun) {
                    AuditCommitService::afterCommit($connection, fn () => event(new SubjectErasedEvent($report)));
                }

                return $report;
            });
        } catch (QueryException) {
            // Laravel includes bound values in query exceptions and their
            // messages. Do not attach the original exception to the failure.
            throw new RuntimeException('The audit erasure could not complete a database operation.');
        }
    }

    /**
     * Digest of each row under legal hold in the erasure scope, as the
     * anonymiser must leave it. The package anonymiser skips those rows
     * itself; this guard holds a product replacement to the same rule.
     *
     * @return array<int|string, string> digest of the whole row by id
     */
    private function heldRowDigests(ConnectionInterface $connection, Activity $activityModel, ?string $organisationId): array
    {
        $qualifiedKey = $activityModel->getQualifiedKeyName();
        // Read unlocked, then lock by primary key only: a locking range scan
        // would block unrelated writers on InnoDB for the whole erasure.
        // shortcut: the held id list is unbounded and kept in PHP, upgrade when legal holds can exceed worker memory.
        $heldIds = $this->heldRowsQuery($connection, $activityModel, $organisationId)
            ->useWritePdo()->orderBy($qualifiedKey)->pluck($activityModel->getKeyName())->all();

        return $this->rowDigests($connection, $activityModel, $heldIds, shouldLock: true);
    }

    /**
     * @param  array<int|string, string>  $heldRowDigests
     *
     * @throws LogicException rolling the erasure back, when a held row changed
     *                        or a hold created after the snapshot was anonymised during the run
     */
    private function assertHeldRowsUnchanged(ConnectionInterface $connection, Activity $activityModel, array $heldRowDigests, Carbon $startedAt, ?string $organisationId): void
    {
        foreach (array_chunk($heldRowDigests, ActivityPageService::maxRows(), true) as $heldRowDigestPage) {
            $currentDigests = $this->rowDigests($connection, $activityModel, array_keys($heldRowDigestPage), shouldLock: false);

            if ($currentDigests !== $heldRowDigestPage) {
                throw new LogicException('The audit anonymiser changed or deleted a row under legal hold: the erasure was rolled back.');
            }
        }

        $this->assertNoHoldAnonymisedAfterSnapshot($connection, $activityModel, $startedAt, $organisationId);
    }

    /**
     * A hold placed after the unlocked snapshot is outside the digest map. If
     * the replacement still anonymised it, the erasure must roll back.
     *
     * @throws LogicException rolling the erasure back, when a new hold was anonymised
     */
    private function assertNoHoldAnonymisedAfterSnapshot(ConnectionInterface $connection, Activity $activityModel, Carbon $startedAt, ?string $organisationId): void
    {
        $table = $activityModel->getTable();
        $hasNewlyAnonymisedHold = $this->heldRowsQuery($connection, $activityModel, $organisationId)
            ->where($table.'.anonymised_at', '>=', $activityModel->fromDateTime($startedAt))
            ->useWritePdo()->limit(1)->exists();

        if ($hasNewlyAnonymisedHold) {
            throw new LogicException('The audit anonymiser changed or deleted a row under legal hold: the erasure was rolled back.');
        }
    }

    /** @return Builder held rows of the erasure scope */
    private function heldRowsQuery(ConnectionInterface $connection, Activity $activityModel, ?string $organisationId): Builder
    {
        $table = $activityModel->getTable();

        return $connection->table($table)
            ->where($table.'.retain_until', '>', $activityModel->fromDateTime(Carbon::now('UTC')))
            ->when($organisationId !== null, fn (Builder $query) => $query->where($table.'.organisation_id', $organisationId));
    }

    /**
     * Digests instead of rows: the held rows of an organisation may not fit in memory.
     *
     * shortcut: the id => digest map stays in PHP for the erasure transaction, upgrade to a bounded digest store once holds can exceed memory.
     *
     * @param  array<mixed>  $ids  in ascending order
     * @return array<int|string, string>
     */
    private function rowDigests(ConnectionInterface $connection, Activity $activityModel, array $ids, bool $shouldLock): array
    {
        $table = $activityModel->getTable();
        $qualifiedKey = $activityModel->getQualifiedKeyName();
        $columns = $activityModel->getConnection()->getSchemaBuilder()->getColumnListing($table);
        $digests = [];

        foreach (array_chunk($ids, ActivityPageService::maxRows()) as $chunkIds) {
            foreach (ActivityPageService::idPages($connection->table($table)->whereIn($qualifiedKey, $chunkIds), $columns) as $pageIds) {
                $rows = $connection->table($table)->whereIn($qualifiedKey, $pageIds)->orderBy($qualifiedKey)
                    ->when($shouldLock, fn (Builder $query) => $query->lockForUpdate())->get();

                foreach ($rows as $row) {
                    $id = $row->id;

                    if (! is_numeric($id)) {
                        throw new RuntimeException('An audit row id could not be read for the held-row snapshot.');
                    }

                    // String ids keep snapshot and verification maps comparable across drivers.
                    $digests[(string) $id] = hash('sha256', serialize($row));
                }
            }
        }

        return $digests;
    }

    /**
     * Every row this erasure anonymised loses its personal salt and is listed
     * in an erasure record of the hash chain. The package anonymiser does
     * both itself; for a product replacement the eraser finishes the job, so
     * audit:verify can tell its erasure from tampering.
     */
    private function releaseUnrecordedDigests(ConnectionInterface $connection, Activity $activityModel, Carbon $startedAt, ?string $organisationId): void
    {
        $table = $activityModel->getTable();
        $qualifiedKey = $activityModel->getQualifiedKeyName();
        $releasedRows = $connection->table($table)
            ->where($table.'.anonymised_at', '>=', $activityModel->fromDateTime($startedAt))
            ->when($organisationId !== null, fn (Builder $query) => $query->where($table.'.organisation_id', $organisationId));
        // Read unlocked, then lock by primary key only: a locking range scan
        // would block unrelated writers on InnoDB for the whole erasure.
        // shortcut: the released id list is unbounded and kept in PHP, upgrade when one erasure can anonymise more rows than fit in memory.
        /** @var list<int|string> $releasedIds */
        $releasedIds = $releasedRows->useWritePdo()->orderBy($qualifiedKey)->pluck($activityModel->getKeyName())->all();

        if ($releasedIds === []) {
            return;
        }

        foreach (array_chunk($releasedIds, ActivityPageService::maxRows()) as $releasedIdPage) {
            $pageRows = $connection->table($table)->whereIn($qualifiedKey, $releasedIdPage)->orderBy($qualifiedKey)->lockForUpdate()->get([$qualifiedKey, $table.'.public_id']);
            /** @var list<string> $pagePublicIds public_id is a non-null uuid column */
            $pagePublicIds = $pageRows->pluck('public_id')->all();

            // By primary key: an update filtered on unindexed columns would lock every scanned row on InnoDB.
            $connection->table($table)->whereIn($qualifiedKey, $pageRows->pluck('id')->all())->update(['personal_salt' => null]);
            ActivityChainService::recordErasure($connection, $table, app(ConfigRepository::class), $pagePublicIds, $organisationId);
        }
    }

    private static function uuid(#[SensitiveParameter] mixed $value): string
    {
        if (! is_string($value) || ! Str::isUuid($value)) {
            throw new InvalidArgumentException('Erasure public and organisation identifiers must be UUIDs.');
        }

        return strtolower($value);
    }

    /** @return list<MorphReferenceData> */
    private function userRefs(#[SensitiveParameter] string $userId): array
    {
        $model = config('auth.providers.users.model');

        if (! is_string($model) || ! is_subclass_of($model, Model::class)) {
            throw new LogicException('Audit erasure requires an Eloquent model in auth.providers.users.model.');
        }

        if (trim($userId) === '') {
            throw new InvalidArgumentException('The erasure user key must be a non-empty string.');
        }

        // The user may already have been deleted. Match both the current
        // morph alias and the class name stored before a map was adopted.
        $refs = [];

        foreach (array_unique([(new $model)->getMorphClass(), $model]) as $morphType) {
            $refs[] = new MorphReferenceData($morphType, $userId);
        }

        return $refs;
    }
}
