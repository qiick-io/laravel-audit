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

    /**
     * Session table of the held-row snapshot. A temporary table keeps the
     * original id set without loading every held id into PHP, and without a
     * schema migration.
     */
    private const string HELD_DIGEST_TABLE = 'audit_erasure_held_digests';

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

                try {
                    if ($shouldCheckReplacement) {
                        $this->snapshotHeldRowDigests($connection, $activityModel, $organisationId);
                    }

                    $report = $this->anonymiser->anonymiseForErasure($activityModel, $subject, $publicIds, $organisationId, $mode, $dryRun);

                    if ($shouldCheckReplacement) {
                        $this->assertHeldRowsUnchanged($connection, $activityModel);
                        $this->releaseUnrecordedDigests($connection, $activityModel, $startedAt, $organisationId);
                    }
                } finally {
                    if ($shouldCheckReplacement) {
                        $this->dropHeldDigestSnapshot($activityModel);
                    }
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
     * Rows under legal hold in the erasure scope, locked, as the anonymiser
     * must leave them. The package anonymiser skips them itself; this guard
     * holds a product replacement to the same rule.
     *
     * The id ceiling is taken once so later pages cannot pick up a hold
     * committed by another session after the snapshot started.
     */
    private function snapshotHeldRowDigests(ConnectionInterface $connection, Activity $activityModel, ?string $organisationId): void
    {
        $this->prepareHeldDigestTable($connection, $activityModel);
        $heldRows = $this->heldRowsQuery($connection, $activityModel, $organisationId);
        $qualifiedKey = $activityModel->getTable().'.'.$activityModel->getKeyName();
        $ceiling = (clone $heldRows)->max($qualifiedKey);

        if ($ceiling === null) {
            return;
        }

        $heldRows->where($qualifiedKey, '<=', $ceiling);

        // Read unlocked, then lock by primary key only: a locking range scan
        // would block unrelated writers on InnoDB for the whole erasure.
        foreach ($this->heldIdPages($heldRows, $qualifiedKey, $activityModel) as $heldIds) {
            foreach ($this->rowDigests($connection, $activityModel, $heldIds, shouldLock: true) as $id => $digest) {
                $connection->table(self::HELD_DIGEST_TABLE)->insert(['id' => $id, 'digest' => $digest]);
            }
        }
    }

    /**
     * @throws LogicException rolling the erasure back, when a held row changed
     */
    private function assertHeldRowsUnchanged(ConnectionInterface $connection, Activity $activityModel): void
    {
        $lastId = null;

        do {
            $page = $connection->table(self::HELD_DIGEST_TABLE)->orderBy('id')->limit(ActivityPageService::maxRows());

            if ($lastId !== null) {
                $page->where('id', '>', $lastId);
            }

            $storedDigests = [];

            foreach ($page->get(['id', 'digest']) as $storedRow) {
                if ((! is_int($storedRow->id) && ! is_string($storedRow->id)) || ! is_string($storedRow->digest)) {
                    throw new RuntimeException('The held-row snapshot stored an unreadable digest.');
                }

                $storedDigests[$storedRow->id] = $storedRow->digest;
            }

            if ($storedDigests === []) {
                return;
            }

            $heldIds = array_keys($storedDigests);
            $currentDigests = $this->rowDigests($connection, $activityModel, $heldIds, shouldLock: false);

            if ($this->digestsByStringId($currentDigests) !== $this->digestsByStringId($storedDigests)) {
                throw new LogicException('The audit anonymiser changed or deleted a row under legal hold: the erasure was rolled back.');
            }

            $lastId = $heldIds[array_key_last($heldIds)];
        } while (count($storedDigests) === ActivityPageService::maxRows());
    }

    /** @return Builder held rows of the erasure scope, without an id ceiling */
    private function heldRowsQuery(ConnectionInterface $connection, Activity $activityModel, ?string $organisationId): Builder
    {
        $table = $activityModel->getTable();

        return $connection->table($table)
            ->where($table.'.retain_until', '>', $activityModel->fromDateTime(Carbon::now('UTC')))
            ->when($organisationId !== null, fn (Builder $query) => $query->where($table.'.organisation_id', $organisationId));
    }

    /**
     * @return \Generator<int, non-empty-list<int|string>>
     */
    private function heldIdPages(Builder $heldRows, string $qualifiedKey, Activity $activityModel): \Generator
    {
        $lastId = null;

        do {
            $page = (clone $heldRows)->orderBy($qualifiedKey)->limit(ActivityPageService::maxRows());

            if ($lastId !== null) {
                $page->where($qualifiedKey, '>', $lastId);
            }

            /** @var list<int|string> $heldIds */
            $heldIds = $page->pluck($activityModel->getKeyName())->all();

            if ($heldIds !== []) {
                yield $heldIds;
                $lastId = $heldIds[array_key_last($heldIds)];
            }
        } while (count($heldIds) === ActivityPageService::maxRows());
    }

    private function prepareHeldDigestTable(ConnectionInterface $connection, Activity $activityModel): void
    {
        $this->dropHeldDigestSnapshot($activityModel);
        $idType = $activityModel->getConnection()->getDriverName() === 'sqlite' ? 'integer' : 'bigint';
        $connection->statement('create temporary table '.self::HELD_DIGEST_TABLE." (id {$idType} primary key, digest varchar(64) not null)");
    }

    private function dropHeldDigestSnapshot(Activity $activityModel): void
    {
        // MySQL DROP TABLE would remove a permanent table of the same name.
        $drop = in_array($activityModel->getConnection()->getDriverName(), ['mysql', 'mariadb'], true)
            ? 'drop temporary table if exists '
            : 'drop table if exists ';
        $activityModel->getConnection()->statement($drop.self::HELD_DIGEST_TABLE);
    }

    /**
     * Digests instead of rows: the held rows of an organisation may not fit in memory.
     *
     * @param  array<mixed>  $ids  in ascending order
     * @return array<int|string, string>
     */
    private function rowDigests(ConnectionInterface $connection, Activity $activityModel, array $ids, bool $shouldLock): array
    {
        $table = $activityModel->getTable();
        $columns = $activityModel->getConnection()->getSchemaBuilder()->getColumnListing($table);
        $digests = [];

        foreach (array_chunk($ids, ActivityPageService::maxRows()) as $chunkIds) {
            foreach (ActivityPageService::idPages($connection->table($table)->whereIn($table.'.id', $chunkIds), $columns) as $pageIds) {
                $rows = $connection->table($table)->whereIn($table.'.id', $pageIds)->orderBy($table.'.id')
                    ->when($shouldLock, fn (Builder $query) => $query->lockForUpdate())->get();

                foreach ($rows as $row) {
                    /** @var int|string $id */
                    $id = $row->id;
                    $digests[$id] = hash('sha256', serialize($row));
                }
            }
        }

        return $digests;
    }

    /**
     * Drivers disagree on whether a bigint id is an int or a numeric string.
     *
     * @param  array<int|string, string>  $digests
     * @return array<string, string>
     */
    private function digestsByStringId(array $digests): array
    {
        $normalised = [];

        foreach ($digests as $id => $digest) {
            $normalised[(string) $id] = $digest;
        }

        return $normalised;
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
        $qualifiedKey = $table.'.'.$activityModel->getKeyName();
        $releasedRows = $connection->table($table)
            ->where($table.'.anonymised_at', '>=', $activityModel->fromDateTime($startedAt))
            ->when($organisationId !== null, fn (Builder $query) => $query->where($table.'.organisation_id', $organisationId));
        $ceiling = (clone $releasedRows)->max($qualifiedKey);

        if ($ceiling === null) {
            return;
        }

        $releasedRows->where($qualifiedKey, '<=', $ceiling);
        $pendingPublicIds = [];

        foreach ($this->heldIdPages($releasedRows, $qualifiedKey, $activityModel) as $releasedIds) {
            $pageRows = $connection->table($table)->whereIn($qualifiedKey, $releasedIds)->orderBy($qualifiedKey)->get([$qualifiedKey, $table.'.public_id']);
            /** @var list<string> $pagePublicIds public_id is a non-null uuid column */
            $pagePublicIds = $pageRows->pluck('public_id')->all();

            if ($pagePublicIds === []) {
                continue;
            }

            // By primary key: an update filtered on unindexed columns would lock every scanned row on InnoDB.
            $connection->table($table)->whereIn($qualifiedKey, $pageRows->pluck('id')->all())->update(['personal_salt' => null]);
            array_push($pendingPublicIds, ...$pagePublicIds);

            while (count($pendingPublicIds) >= ActivityChainService::ERASED_ROWS_PER_RECORD) {
                $proofPublicIds = array_splice($pendingPublicIds, 0, ActivityChainService::ERASED_ROWS_PER_RECORD);
                ActivityChainService::recordErasure($connection, $table, app(ConfigRepository::class), $proofPublicIds, $organisationId);
            }
        }

        if ($pendingPublicIds !== []) {
            ActivityChainService::recordErasure($connection, $table, app(ConfigRepository::class), $pendingPublicIds, $organisationId);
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
