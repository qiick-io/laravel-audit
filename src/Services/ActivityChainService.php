<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Carbon\Exceptions\InvalidFormatException;
use Closure;
use DateTimeInterface;
use Generator;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\Connection;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\DeadlockException;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\QueryException;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use InvalidArgumentException;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Models\Activity;
use RuntimeException;
use stdClass;

/**
 * The tamper-evident hash chain of activity_log (issue #34, decision
 * 2026-12-01-schema-headroom): one chain per `chain_key` (the organisation,
 * null = the instance), ordered by the position assigned during sealing.
 *
 * Rows are written without a hash, so an audit write never waits on a chain
 * lock. `audit:seal` (hourly) links every row older than SEAL_DELAY_MINUTES,
 * in id order:
 *
 * - `personal_digest` = tagged HMAC-SHA-256 of a fresh random `personal_salt` and
 *   the personal columns. Erasure scrubs those columns and deletes the salt
 *   (crypto-shredding: the digest can no longer confirm a guess), and records
 *   a digest of what remains on each erased row in an `audit` / `anonymised`
 *   row, so the link and retained evidence stay verifiable;
 * - `content_hash` = tagged HMAC-SHA-256 of `previous_hash`, the columns that never
 *   change after the write and identify no person, and the personal digest.
 *   A separate retention signature authenticates the mutable legal-hold
 *   date and the inputs that determine which rows the retention job can remove.
 *
 * Every value enters a payload length-prefixed, so no two rows can share a
 * payload by moving bytes between columns, whatever the bytes are.
 *
 * @internal
 */
final class ActivityChainService
{
    /** Minimum age before a visible row enters the chain. */
    public const int SEAL_DELAY_MINUTES = 5;

    /** audit:seal runs hourly: an unsealed row older than this was missed. */
    public const int UNSEALED_WARNING_MINUTES = 60 + self::SEAL_DELAY_MINUTES;

    public const string ERASURE_LOG_NAME = 'audit';

    public const string ERASURE_EVENT = 'anonymised';

    /** The audit entry that records a trusted review of historical gaps. */
    public const string GAP_REVIEW_EVENT = 'historical-gaps-acknowledged';

    /** The audit entry that records a trusted review of a historical break. */
    public const string BREAK_REVIEW_EVENT = 'historical-break-acknowledged';

    /**
     * The audit entry the evidence migration seals into each chain it signs, so
     * every initialisation stays visible in the signed chain and in audit:verify.
     */
    public const string EVIDENCE_INITIALISED_EVENT = 'chain-evidence-initialised';

    /** The audit entry that records a trusted review of a chain evidence initialisation. */
    public const string INITIALISATION_REVIEW_EVENT = 'chain-initialisation-acknowledged';

    public const string ERASED_IDS_PROPERTY = 'anonymised_public_ids';

    public const string ERASED_ROWS_PROPERTY = 'anonymised_rows';

    public const string ERASURE_ORGANISATION_PROPERTY = 'erasure_organisation_id';

    /** Erased rows listed per erasure record, so each JSON document has a bounded size. */
    public const int ERASED_ROWS_PER_RECORD = 1000;

    private const int CHUNK_SIZE = 500;

    /** Three SQL bindings per digest, within SQLite's portable parameter budget. */
    private const int LEGACY_BACKFILL_BATCH_SIZE = 250;

    public const string EVIDENCE_TABLE = 'audit_chain_evidence';

    /** Position zero is reserved for the latest seal checkpoint in each partition. */
    private const int CHECKPOINT_POSITION = 0;

    private const string HISTORICAL_GAP = 'historical-gap';

    private const string HISTORICAL_BREAK = 'historical-break';

    private const string ACKNOWLEDGED_GAP = 'acknowledged-gap';

    private const string ACKNOWLEDGED_BREAK = 'acknowledged-break';

    /** Signed record of the first seal of a chain. */
    private const string CHAIN_START = 'chain-start';

    /** Signed record of the evidence migration signing existing rows; it awaits a trusted review. */
    private const string INITIALISATION = 'chain-initialisation';

    private const string ACKNOWLEDGED_INITIALISATION = 'acknowledged-initialisation';

    /**
     * Chain records live above every seal position (2^62), so no receipt range can reach them.
     * The checkpoint manifest covers them, so deleting one breaks the chain.
     */
    private const int CHAIN_RECORD_POSITION_FLOOR = 4611686018427387904;

    /** @var list<string> */
    private const array CHAIN_RECORD_KINDS = [self::CHAIN_START, self::INITIALISATION, self::ACKNOWLEDGED_INITIALISATION];

    /**
     * Columns that never change after the write and identify no person.
     *
     * @return list<string>
     */
    private static function contentColumns(): array
    {
        return ['public_id', 'log_name', 'event', 'subject_type', 'causer_type', 'organisation_id', 'schema_version', 'chain_key', 'chain_position', 'previous_created_at', 'batch_uuid', 'created_at', 'is_erasure_record', 'personal_digest'];
    }

    /** @return list<string> */
    private static function retentionColumns(): array
    {
        return ['id', 'public_id', 'chain_key', 'chain_position', 'content_hash', 'log_name', 'created_at', 'is_erasure_record', 'retain_until', 'retention_digest'];
    }

    private static function hasAuthenticRetention(stdClass $row, ActivityHashService $hashes): bool
    {
        try {
            return $hashes->verifies(self::text($row->retention_digest), self::retentionPayload($row), self::signedAt($row));
        } catch (InvalidFormatException) {
            return false;
        }
    }

    private static function hasAuthenticContent(stdClass $row, ActivityHashService $hashes): bool
    {
        try {
            return $hashes->verifies(self::text($row->content_hash), self::contentPayload($row), self::signedAt($row));
        } catch (InvalidFormatException) {
            return false;
        }
    }

    /** @return Generator<string> */
    private static function retentionPayload(stdClass $row): Generator
    {
        yield "audit-retention:v1\n";
        yield from self::payload($row, array_values(array_diff(self::retentionColumns(), ['retention_digest'])));
    }

    /** Initialise legacy state only as part of creating the evidence schema. */
    public static function initialiseEvidence(): void
    {
        $activity = Activity::newConfiguredModel();
        $connection = $activity->getConnection();
        $table = $activity->getTable();

        // Keep the data bootstrap atomic even on engines that committed the schema changes.
        $connection->transaction(function () use ($activity, $connection, $table): void {
            $rows = $connection->table($table)->useWritePdo();
            // Serialise competing initialisers before checking for prior signatures.
            (clone $rows)->orderBy('id')->lockForUpdate()->first(['id']);

            if ((clone $rows)->whereNotNull('retention_digest')->exists() || self::evidence($connection, $table)->exists()) {
                // A migration re-run after the backfill committed, e.g. when the migration-history insert failed:
                // accept it only when the full verification passes, with the migration's own findings allowed.
                $breaks = (new self)->verifySnapshot($activity, app(ConfigRepository::class), allowsHistoricalFindings: true)['breaks'];

                if ($breaks === []) {
                    return;
                }

                $findings = implode('; ', array_map(fn (string $chain, string $break): string => "chain {$chain}: {$break}", array_keys($breaks), $breaks));

                throw new RuntimeException("Audit chain evidence is already initialised but does not verify against the activity rows: {$findings}.");
            }

            $positioned = $rows->whereNotNull('chain_position');

            if (! $positioned->exists()) {
                return;
            }

            $hashes = ActivityHashService::fromConfig(app(ConfigRepository::class));
            $recordedAt = Carbon::now('UTC')->format('Y-m-d H:i:s');
            $columns = [...self::retentionColumns(), 'previous_hash', 'chain_partition', ...array_diff(self::contentColumns(), self::retentionColumns())];

            foreach ((clone $positioned)->select($columns)->lazyById(self::LEGACY_BACKFILL_BATCH_SIZE)->chunk(self::LEGACY_BACKFILL_BATCH_SIZE) as $batch) {
                $digests = [];

                foreach ($batch as $row) {
                    $digest = self::legacyRetentionDigest($row, $hashes);

                    if ($digest === null) {
                        $break = (object) [
                            'activity_table' => $table, 'chain_partition' => $row->chain_partition, 'first_position' => $row->chain_position,
                            'last_position' => $row->chain_position, 'content_hash' => '', 'created_at' => $recordedAt, 'kind' => self::HISTORICAL_BREAK,
                        ];
                        $connection->table(self::EVIDENCE_TABLE)->insert([...(array) $break, 'digest' => $hashes->hash(self::evidencePayload($break))]);
                    } else {
                        $digests[] = ['id' => self::text($row->id), 'digest' => $digest];
                    }
                }

                if ($digests !== []) {
                    self::writeLegacyDigests($connection, $table, $digests);
                }
            }

            foreach ($positioned->select('chain_partition')->distinct()->lazyById(self::CHUNK_SIZE, 'chain_partition') as $chain) {
                $partition = self::text($chain->chain_partition);
                $rows = self::positionedChain($connection->table($table)->useWritePdo(), $partition === '' ? null : $partition)
                    ->whereNotNull('chain_position')->select(['chain_position', 'previous_hash', 'previous_created_at', 'content_hash', 'created_at', 'retention_digest']);
                $previous = null;
                $chainRows = 0;

                foreach ($rows->lazyById(self::CHUNK_SIZE, 'chain_position') as $row) {
                    $firstMissing = (int) self::text($previous?->chain_position) + 1;
                    $lastMissing = (int) self::text($row->chain_position) - 1;

                    if ($lastMissing >= $firstMissing && $row->retention_digest !== null && is_string($row->previous_hash)) {
                        $gap = (object) [
                            'activity_table' => $table, 'chain_partition' => $partition, 'first_position' => $firstMissing,
                            'last_position' => $lastMissing, 'previous_hash' => $previous?->content_hash, 'content_hash' => $row->previous_hash,
                            'created_at' => $row->previous_created_at ?? $row->created_at, 'kind' => self::HISTORICAL_GAP,
                        ];
                        $connection->table(self::EVIDENCE_TABLE)->insert([...(array) $gap, 'digest' => $hashes->hash(self::evidencePayload($gap))]);
                    }

                    $previous = $row;
                    $chainRows++;
                }

                if ($previous !== null) {
                    $hasValidHead = $previous->retention_digest !== null;
                    $position = (int) self::text($previous->chain_position);
                    $contentHash = $hasValidHead ? self::text($previous->content_hash) : '';
                    $createdAt = $hasValidHead ? self::text($previous->created_at) : $recordedAt;
                    $recordId = self::insertAuditEntry($activity, $connection, $partition, self::EVIDENCE_INITIALISED_EVENT, 'Audit chain evidence initialised',
                        ['rows' => $chainRows, 'head_position' => $position], null);

                    // The signed initialisation record binds every initialisation to the checkpoint, also after a damaged
                    // head. The entry is sealed onto a valid head; after a damaged one it waits for the reviewed break.
                    self::recordChain($connection, $table, $partition, self::INITIALISATION, $position, $contentHash, $recordedAt, $hashes);

                    if ($hasValidHead) {
                        $record = $connection->table($table)->useWritePdo()->where('id', $recordId)->sole();
                        self::sealRow($connection, $table, $record, $contentHash, $createdAt, ++$position, $hashes);
                        $contentHash = self::text($record->content_hash);
                        $createdAt = self::text($record->created_at);
                    }

                    self::saveCheckpoint($connection, $table, $partition, $position, $contentHash, $createdAt, $hashes);
                }
            }
        });
    }

    /** Appends a signed chain record above the seal positions, before the caller saves the checkpoint. */
    private static function recordChain(ConnectionInterface $connection, string $table, string $partition, string $kind, int $lastPosition, string $contentHash, string $createdAt, ActivityHashService $hashes): void
    {
        $latest = (int) self::text(self::evidence($connection, $table)->where('chain_partition', $partition)
            ->where('first_position', '>=', self::CHAIN_RECORD_POSITION_FLOOR)->max('first_position'));
        $record = (object) [
            'activity_table' => $table, 'chain_partition' => $partition, 'first_position' => max($latest + 1, self::CHAIN_RECORD_POSITION_FLOOR + 1),
            'last_position' => $lastPosition, 'content_hash' => $contentHash, 'created_at' => $createdAt, 'kind' => $kind,
        ];
        $connection->table(self::EVIDENCE_TABLE)->insert([...(array) $record, 'digest' => $hashes->hash(self::evidencePayload($record))]);
    }

    /**
     * Acknowledge one chain evidence initialisation after a trusted operator compares the chain
     * with independent evidence. `$sequence` is the one `audit:verify --json` listed.
     */
    public static function acknowledgeChainInitialisation(?string $organisationId, int $sequence, string $reason, Model $reviewer): void
    {
        if ($sequence <= 0 || ($organisationId !== null && ! Str::isUuid($organisationId))) {
            throw new InvalidArgumentException('A chain initialisation requires a chain and a positive sequence.');
        }

        $reviewerReference = self::reviewerReference($reason, $reviewer, 'Acknowledging a chain initialisation requires a reason and a stored reviewer.');
        $activity = Activity::newConfiguredModel();
        $connection = $activity->getConnection();
        $table = $activity->getTable();
        $hashes = ActivityHashService::fromConfig(app(ConfigRepository::class));
        $partition = strtolower($organisationId ?? '');

        $connection->transaction(function () use ($activity, $connection, $table, $sequence, $partition, $hashes, $reason, $reviewerReference): void {
            $evidence = self::evidence($connection, $table)->where('chain_partition', $partition);
            $checkpoint = (clone $evidence)->where('first_position', self::CHECKPOINT_POSITION)->lockForUpdate()->first();
            $query = (clone $evidence)->where('first_position', self::CHAIN_RECORD_POSITION_FLOOR + $sequence);
            $record = $query->lockForUpdate()->first();

            if ($checkpoint === null || ! self::hasAuthenticCheckpoint($evidence, $checkpoint, $hashes)
                || $record === null || $record->kind !== self::INITIALISATION || ! self::hasAuthenticReceipt($record, $hashes)) {
                throw new RuntimeException('There is no authenticated chain initialisation awaiting acknowledgement at that sequence.');
            }

            $record->kind = self::ACKNOWLEDGED_INITIALISATION;
            $query->update(['kind' => $record->kind, 'digest' => $hashes->hash(self::evidencePayload($record))]);
            self::refreshCheckpoint($connection, $table, $partition, $checkpoint, $hashes);
            self::insertAuditEntry($activity, $connection, $partition, self::INITIALISATION_REVIEW_EVENT, 'Chain evidence initialisation acknowledged after review',
                ['sequence' => $sequence, 'reason' => $reason], $reviewerReference);
        });
    }

    private static function hasAuthenticReceipt(stdClass $receipt, ActivityHashService $hashes): bool
    {
        try {
            return $hashes->verifies(self::text($receipt->digest), self::evidencePayload($receipt), self::signedAt($receipt));
        } catch (InvalidFormatException) {
            return false;
        }
    }

    private static function legacyRetentionDigest(stdClass $row, ActivityHashService $hashes): ?string
    {
        try {
            return $hashes->verifies(self::text($row->content_hash), self::contentPayload($row), self::signedAt($row))
                ? $hashes->hash(self::retentionPayload($row))
                : null;
        } catch (InvalidFormatException) {
            return null;
        }
    }

    /** @param non-empty-list<array{id: string, digest: string}> $digests */
    private static function writeLegacyDigests(Connection $connection, string $table, array $digests): void
    {
        $grammar = $connection->getQueryGrammar();
        $wrappedTable = $grammar->wrapTable($table);
        $id = $grammar->wrap('id');
        $retentionDigest = $grammar->wrap('retention_digest');
        $cases = implode(' ', array_fill(0, count($digests), 'when ? then ?'));
        $ids = implode(', ', array_fill(0, count($digests), '?'));
        $bindings = [];

        foreach ($digests as $digest) {
            $bindings[] = $digest['id'];
            $bindings[] = $digest['digest'];
        }

        $updated = $connection->update("update {$wrappedTable} set {$retentionDigest} = case {$id} {$cases} end where {$id} in ({$ids}) and {$retentionDigest} is null",
            [...$bindings, ...array_column($digests, 'id')]);

        if ($updated !== count($digests)) {
            throw new RuntimeException('The audit log changed during the evidence backfill.');
        }
    }

    /** @param list<string> $publicIds */
    public static function placeLegalHold(array $publicIds, DateTimeInterface $until): void
    {
        $expires = Carbon::instance($until)->utc();

        if ($publicIds === [] || ! $expires->isFuture() || ! collect($publicIds)->every(fn (string $publicId): bool => Str::isUuid($publicId))) {
            throw new InvalidArgumentException('A legal hold requires activity UUIDs and a future expiration.');
        }

        $activity = Activity::newConfiguredModel();
        $connection = $activity->getConnection();
        $table = $activity->getTable();
        $hashes = ActivityHashService::fromConfig(app(ConfigRepository::class));
        $publicIds = array_unique(array_map(strtolower(...), $publicIds));

        $connection->transaction(function () use ($activity, $connection, $table, $hashes, $publicIds, $expires): void {
            $rows = $connection->table($table)->whereIn('public_id', $publicIds)->orderBy('id')->lockForUpdate()->get(self::retentionColumns());
            $checkpoints = [];

            if ($rows->count() !== count($publicIds)) {
                throw new RuntimeException('One or more activity rows are unavailable for a legal hold.');
            }

            foreach ($rows as $row) {
                if ($row->chain_position === null || $row->content_hash === null) {
                    throw new RuntimeException('Every activity row must be sealed before placing a legal hold.');
                }

                if (! self::hasAuthenticRetention($row, $hashes)) {
                    throw new RuntimeException('Cannot place a legal hold on an activity row that failed retention verification.');
                }

                $partition = self::text($row->chain_key);

                if (! isset($checkpoints[$partition])) {
                    $checkpoints[$partition] = self::requireCheckpoint($connection, $table, $partition, $hashes);
                }

                $current = $row->retain_until === null ? null : self::utc($row->retain_until);
                $row->retain_until = $activity->fromDateTime($current === null || $expires->isAfter($current) ? $expires : $current);
                $connection->table($table)->where('id', $row->id)->update([
                    'retain_until' => $row->retain_until,
                    'retention_digest' => $hashes->hash(self::retentionPayload($row)),
                ]);
            }

            foreach ($checkpoints as $partition => $checkpoint) {
                self::refreshCheckpoint($connection, $table, (string) $partition, $checkpoint, $hashes);
            }
        });
    }

    /** Acknowledge only a gap inventoried and signed by the evidence migration. */
    public static function acknowledgeHistoricalGap(?string $organisationId, int $firstPosition, string $reason, Model $reviewer): void
    {
        self::acknowledgeHistoricalGaps($organisationId, [$firstPosition], $reason, $reviewer);
    }

    /**
     * Acknowledge the listed gaps of one chain in one reviewed step. Only the
     * listed first positions are acknowledged, so a gap found later needs its own review.
     *
     * @param  list<int>  $firstPositions
     */
    public static function acknowledgeHistoricalGaps(?string $organisationId, array $firstPositions, string $reason, Model $reviewer): void
    {
        $positions = array_filter($firstPositions, fn (mixed $position): bool => is_int($position) && $position > self::CHECKPOINT_POSITION);

        if ($positions === [] || $positions !== $firstPositions || array_unique($positions) !== $positions) {
            throw new InvalidArgumentException('Acknowledging historical gaps requires distinct positive first seal positions.');
        }

        $reviewerReference = self::reviewerReference($reason, $reviewer, 'Acknowledging historical gaps requires a reason and a stored reviewer.');

        if ($organisationId !== null && ! Str::isUuid($organisationId)) {
            throw new InvalidArgumentException('A historical gap requires a chain and a positive seal position.');
        }

        $activity = Activity::newConfiguredModel();
        $connection = $activity->getConnection();
        $hashes = ActivityHashService::fromConfig(app(ConfigRepository::class));
        $partition = strtolower($organisationId ?? '');

        $connection->transaction(function () use ($activity, $connection, $partition, $positions, $hashes, $reason, $reviewerReference): void {
            $acknowledged = [];

            foreach ($positions as $firstPosition) {
                $query = self::evidence($connection, $activity->getTable())->where('chain_partition', $partition)->where('first_position', $firstPosition);
                $gap = $query->lockForUpdate()->first();

                if ($gap === null || $gap->kind !== self::HISTORICAL_GAP || ! $hashes->verifies(self::text($gap->digest), self::evidencePayload($gap), self::signedAt($gap))) {
                    throw new RuntimeException('There is no authenticated historical gap awaiting acknowledgement at that position.');
                }

                $gap->kind = self::ACKNOWLEDGED_GAP;
                $query->update(['kind' => $gap->kind, 'digest' => $hashes->hash(self::evidencePayload($gap))]);
                $acknowledged[] = ['first_position' => $firstPosition, 'last_position' => (int) self::text($gap->last_position)];
            }

            self::insertAuditEntry($activity, $connection, $partition, self::GAP_REVIEW_EVENT, 'Historical gaps acknowledged after review',
                ['gaps' => $acknowledged, 'reason' => $reason], $reviewerReference);
        });
    }

    private static function reviewerReference(string $reason, Model $reviewer, string $message): MorphReferenceData
    {
        $reviewerReference = MorphReferenceData::of($reviewer);

        if (trim($reason) === '' || ! $reviewer->exists || ! $reviewer->newQueryWithoutScopes()->useWritePdo()->whereKey($reviewerReference->id)->exists()) {
            throw new InvalidArgumentException($message);
        }

        return $reviewerReference;
    }

    /**
     * Written directly in the caller's transaction: no logger setting, credential or resolver can drop
     * the entry, replace the reviewer or move it out of the chain, and a failed write rolls back.
     *
     * @param  array<string, mixed>  $properties
     */
    private static function insertAuditEntry(Activity $activity, ConnectionInterface $connection, string $partition, string $event, string $description, array $properties, ?MorphReferenceData $causer): int
    {
        $organisationId = $partition === '' ? null : $partition;
        $now = $activity->fromDateTime(Carbon::now('UTC'));

        return $connection->table($activity->getTable())->insertGetId([
            'public_id' => Str::uuid7()->toString(),
            'log_name' => self::ERASURE_LOG_NAME,
            'event' => $event,
            'description' => $description,
            // The secret floor every logged entry passes: a credential pasted into a reason is redacted.
            'properties' => json_encode(SecretAttributeFloorService::configured()->redactProperties(['organisation_id' => $organisationId, ...$properties]), JSON_THROW_ON_ERROR),
            'causer_type' => $causer?->type,
            Activity::idColumn('causer_id') => $causer?->id,
            'causer_morph_uuid' => Activity::lookupUuid($causer?->id),
            'organisation_id' => $organisationId,
            'chain_key' => $organisationId,
            'schema_version' => Activity::currentSchemaVersion(),
            'created_at' => $now,
            'updated_at' => $now,
        ]);
    }

    /** A historical break remains evidence even when its partition resumes maintenance. */
    public static function acknowledgeHistoricalBreak(?string $organisationId, int $position, string $reason, Model $reviewer): void
    {
        if ($position <= self::CHECKPOINT_POSITION || ($organisationId !== null && ! Str::isUuid($organisationId))) {
            throw new InvalidArgumentException('A historical break requires a chain and a positive seal position.');
        }

        $reviewerReference = self::reviewerReference($reason, $reviewer, 'Acknowledging a historical break requires a reason and a stored reviewer.');

        $activity = Activity::newConfiguredModel();
        $connection = $activity->getConnection();
        $table = $activity->getTable();
        $hashes = ActivityHashService::fromConfig(app(ConfigRepository::class));
        $partition = strtolower($organisationId ?? '');

        $connection->transaction(function () use ($activity, $connection, $table, $position, $partition, $hashes, $reason, $reviewerReference): void {
            $evidence = self::evidence($connection, $table)->where('chain_partition', $partition);
            $checkpoint = (clone $evidence)->where('first_position', self::CHECKPOINT_POSITION)->lockForUpdate()->first();
            $query = (clone $evidence)->where('first_position', $position);
            $break = $query->lockForUpdate()->first();

            if ($checkpoint === null || ! self::hasAuthenticCheckpoint($evidence, $checkpoint, $hashes)
                || $break === null || $break->kind !== self::HISTORICAL_BREAK || ! $hashes->verifies(self::text($break->digest), self::evidencePayload($break), self::signedAt($break))) {
                throw new RuntimeException('There is no authenticated historical break awaiting acknowledgement at that position.');
            }

            $break->kind = self::ACKNOWLEDGED_BREAK;
            $digest = $hashes->hash(self::evidencePayload($break));
            $query->update(['kind' => $break->kind, 'digest' => $digest]);

            if ((int) self::text($checkpoint->last_position) === $position) {
                // The old tail has no trustworthy content hash. The signed acknowledgement anchors the restart.
                $checkpoint->content_hash = $digest;
            }

            self::refreshCheckpoint($connection, $table, $partition, $checkpoint, $hashes);
            self::insertAuditEntry($activity, $connection, $partition, self::BREAK_REVIEW_EVENT, 'Historical break acknowledged after review',
                ['position' => $position, 'reason' => $reason], $reviewerReference);
        });
    }

    /**
     * Columns that hold or point at personal data; erasure may change them.
     *
     * @return list<string>
     */
    private static function personalColumns(): array
    {
        return [
            'description', Activity::idColumn('subject_id'), Activity::idColumn('causer_id'),
            'actor_principal_public_id', 'owner_principal_public_id',
            'subject_morph_uuid', 'causer_morph_uuid', 'api_key_id', 'api_key_created_by',
            'attribute_changes', 'properties', 'request_id', 'trace_id',
        ];
    }

    /**
     * Appends committed rows older than SEAL_DELAY_MINUTES in chunks.
     * Rows are read unlocked, then locked by primary key after the chain
     * head, and each update requires `content_hash IS NULL`: a concurrent
     * seal makes this run stop on that chain, never fork it.
     *
     * Reports skipped evidence after sealing so a retry cannot duplicate its warning.
     *
     * @param  (Closure(int): void)|null  $warnAboutSkipped
     * @return array{sealed: int, failed_chains: list<string>}
     */
    public function seal(?Closure $warnAboutSkipped = null): array
    {
        $activityModel = Activity::newConfiguredModel();
        $connection = $activityModel->getConnection();
        $table = $activityModel->getTable();
        $hashes = ActivityHashService::fromConfig(app(ConfigRepository::class));
        $cutoff = Carbon::now('UTC')->subMinutes(self::SEAL_DELAY_MINUTES);
        $sealedRows = 0;
        $skippedRows = 0;
        $failedChains = [];

        $unsealedRows = $connection->table($table)->useWritePdo()
            ->whereNull('content_hash')->where('created_at', '<=', $activityModel->fromDateTime($cutoff));
        $missingCheckpointRows = self::withoutCheckpoint($connection, $table);

        foreach (self::chainPartitionsToSeal($unsealedRows, $missingCheckpointRows) as $chainKey) {
            $afterId = null;

            try {
                do {
                    $chunk = $connection->transaction(
                        fn (): ?array => $this->sealChunk($connection, $table, $chainKey, $cutoff, $hashes, $afterId),
                        attempts: 3,
                    );

                    if ($chunk === null) {
                        $failedChains[] = $chainKey ?? 'instance';
                        $afterId = null;
                    } else {
                        $sealedRows += $chunk['sealed'];
                        $skippedRows += $chunk['skipped'];
                        $afterId = $chunk['after_id'];
                    }
                } while ($afterId !== null);
            } catch (UniqueConstraintViolationException|DeadlockException) {
                // A concurrent seal claimed a position or won a deadlock. The losing chunk rolled back.
            } catch (QueryException $exception) {
                // Laravel rethrows a deadlock that outlasts its attempts as a
                // QueryException. The SQLSTATE names it in every server language.
                if (! in_array((string) $exception->getCode(), ['40001', '40P01'], true)) {
                    throw $exception;
                }
            }
        }

        if ($skippedRows > 0) {
            Log::warning('Audit seal skipped unauthenticated erasure records.', ['skipped_rows' => $skippedRows]);
            $warnAboutSkipped?->__invoke($skippedRows);
        }

        return ['sealed' => $sealedRows, 'failed_chains' => $failedChains];
    }

    /** @return array{sealed: int, skipped: int, after_id: ?string}|null Null means the head failed verification. */
    private function sealChunk(ConnectionInterface $connection, string $table, ?string $chainKey, Carbon $cutoff, ActivityHashService $hashes, ?string $afterId): ?array
    {
        $progress = ['sealed' => 0, 'skipped' => 0, 'after_id' => null];
        $oldestSealed = null;
        $evidence = self::evidence($connection, $table)->where('chain_partition', $chainKey ?? '');
        $checkpoint = (clone $evidence)->where('first_position', self::CHECKPOINT_POSITION)->lockForUpdate()->first();
        $head = self::head($connection, $table, $chainKey);

        if (($checkpoint === null && ($head !== null || $evidence->exists()))
            || ($checkpoint !== null && ! self::hasValidCheckpoint($evidence, $checkpoint, $head, $hashes))
            || ($head !== null && ! $hashes->verifies(self::text($head->content_hash), self::contentPayload($head), self::signedAt($head)))) {
            return null;
        }

        $checkpointPosition = (int) self::text($checkpoint?->last_position);
        $previousHash = $checkpoint?->content_hash;
        $previousCreatedAt = $checkpoint?->created_at;
        $chainPosition = $checkpointPosition;
        $unsealed = self::chain($connection->table($table)->useWritePdo(), $chainKey)
            ->whereNull('content_hash')->whereNull('chain_position');

        if ($afterId !== null) {
            $unsealed->where('id', '>', $afterId);
        }

        $candidates = $unsealed->orderBy('id')->limit(self::CHUNK_SIZE)
            ->get(['id', 'is_erasure_record', 'created_at'])->all();
        $ids = [];

        // Leave ordinary young rows for the next run. Authenticate erasure
        // candidates under lock before allowing their date to defer a batch.
        foreach ($candidates as $candidate) {
            if (! $candidate->is_erasure_record && self::utc($candidate->created_at)->isAfter($cutoff)) {
                break;
            }

            $ids[] = self::text($candidate->id);
        }

        $rows = $connection->table($table)->whereIn('id', $ids)->whereNull('content_hash')->whereNull('chain_position')->lockForUpdate();

        // Another seal got there first: this chain waits for the next run.
        if (count((clone $rows)->orderBy('id')->pluck('id')->all()) !== count($ids)) {
            return $progress;
        }

        // Advance over skipped rows for this run without modifying the evidence.
        $progress['after_id'] = count($ids) === self::CHUNK_SIZE ? self::text(end($ids)) : null;

        foreach (ActivityPageService::rows($rows, self::personalColumns()) as $row) {
            if ($row->retention_digest !== null && ! self::hasAuthenticRetention($row, $hashes)) {
                throw new RuntimeException('Cannot seal an audit row that failed retention verification.');
            }

            if ($row->is_erasure_record && ! self::hasAuthenticatedErasureProof($row, $hashes)) {
                $progress['skipped']++;

                continue;
            }

            if (self::utc($row->created_at)->isAfter($cutoff)) {
                $progress['after_id'] = null;

                break;
            }

            self::sealRow($connection, $table, $row, $previousHash, $previousCreatedAt, ++$chainPosition, $hashes);
            $previousHash = $row->content_hash;
            $previousCreatedAt = $row->created_at;
            $oldestSealed = $oldestSealed === null ? self::utc($row->created_at) : $oldestSealed->min(self::utc($row->created_at));
            $progress['sealed']++;
        }

        if ($chainPosition > $checkpointPosition) {
            if ($checkpoint === null) {
                // The first seal of a chain leaves a signed, dated start record. When the entries it signs waited
                // longer than an hourly seal allows, the chain may have been reset, so the start awaits review.
                $now = Carbon::now('UTC');
                $isLate = $oldestSealed !== null && $oldestSealed->isBefore($now->copy()->subMinutes(self::UNSEALED_WARNING_MINUTES));
                self::recordChain($connection, $table, $chainKey ?? '', $isLate ? self::INITIALISATION : self::CHAIN_START, $chainPosition, self::text($previousHash), $now->format('Y-m-d H:i:s'), $hashes);
            } elseif ($oldestSealed !== null && ! (clone $evidence)->where('kind', self::INITIALISATION)->exists()) {
                // A later seal must not sign entries that predate the chain's first seal either: honest writes
                // never do, a reset that sets old rows aside or a backdated import does, so it awaits review.
                $startedAt = (clone $evidence)->whereIn('kind', self::CHAIN_RECORD_KINDS)->min('created_at');

                if ($startedAt !== null && $oldestSealed->isBefore(self::utc($startedAt)->subMinutes(self::UNSEALED_WARNING_MINUTES))) {
                    self::recordChain($connection, $table, $chainKey ?? '', self::INITIALISATION, $chainPosition, self::text($previousHash), Carbon::now('UTC')->format('Y-m-d H:i:s'), $hashes);
                }
            }

            self::saveCheckpoint($connection, $table, $chainKey ?? '', $chainPosition, self::text($previousHash), self::text($previousCreatedAt), $hashes);
        }

        return $progress;
    }

    private static function sealRow(ConnectionInterface $connection, string $table, stdClass $row, mixed $previousHash, mixed $previousCreatedAt, int $position, ActivityHashService $hashes): void
    {
        if (! $row->is_erasure_record) {
            $row->personal_salt = bin2hex(random_bytes(16));
            $row->personal_digest = $hashes->hash(self::personalPayload($row));
        }

        $row->previous_hash = $previousHash;
        $row->previous_created_at = $previousCreatedAt;
        $row->chain_position = $position;
        $row->content_hash = $hashes->hash(self::contentPayload($row));

        $connection->table($table)->where('id', $row->id)->whereNull('content_hash')->update([
            'personal_salt' => $row->personal_salt,
            'personal_digest' => $row->personal_digest,
            'previous_hash' => $row->previous_hash,
            'previous_created_at' => $row->previous_created_at,
            'chain_position' => $row->chain_position,
            'content_hash' => $row->content_hash,
            'retention_digest' => $hashes->hash(self::retentionPayload($row)),
        ]);
    }

    /**
     * Walks every chain end to end. Per chain it reports the first break: a
     * changed row, a personal digest that no longer matches, a salt deleted
     * without a recorded erasure, or a broken link. Missing sealed positions
     * must be covered by authenticated receipts from the retention job. Unsealed rows
     * older than UNSEALED_WARNING_MINUTES are warnings: audit:seal missed them.
     * The proofs and the rows come from one snapshot, so an erasure or a context
     * expiry that commits meanwhile is no break.
     *
     * @return array{verified: int, gaps: int, historical_gaps: int, breaks: array<string, string>, reviews: array<string, list<array{organisation_id: ?string, first_position: int, last_position: int, predates_retention_floors: bool}>>, initialisations: array<string, list<array{organisation_id: ?string, sequence: int, created_at: string, is_acknowledged: bool}>>, starts: array<string, list<array{organisation_id: ?string, sequence: int, created_at: string}>>, warnings: list<string>}
     */
    public function verify(ConfigRepository $config): array
    {
        $activityModel = Activity::newConfiguredModel();

        return AuditSnapshotService::read($activityModel->getConnection(), fn (): array => $this->verifySnapshot($activityModel, $config));
    }

    /** @return array{verified: int, gaps: int, historical_gaps: int, breaks: array<string, string>, reviews: array<string, list<array{organisation_id: ?string, first_position: int, last_position: int, predates_retention_floors: bool}>>, initialisations: array<string, list<array{organisation_id: ?string, sequence: int, created_at: string, is_acknowledged: bool}>>, starts: array<string, list<array{organisation_id: ?string, sequence: int, created_at: string}>>, warnings: list<string>} */
    private function verifySnapshot(Activity $activityModel, ConfigRepository $config, bool $allowsHistoricalFindings = false): array
    {
        $connection = $activityModel->getConnection();
        $table = $activityModel->getTable();
        $now = Carbon::now('UTC');
        $hashes = ActivityHashService::fromConfig($config);
        // Missing rows of any log were protected at least until the longest minimum age.
        $longestRetentionFloor = $now->copy()->subDays(RetentionPurgeService::fromConfig($config)->securityRetentionDays);
        // shortcut: the verify report maps grow with breaks, reviews and starts, upgrade when a partition can report more findings than fit in memory.
        $report = ['verified' => 0, 'gaps' => 0, 'historical_gaps' => 0, 'breaks' => [], 'reviews' => [], 'initialisations' => [], 'starts' => [], 'warnings' => []];
        $erasedRowDigests = $this->erasedRowDigests($connection, $table, $hashes, $report['breaks']);

        $activityRows = $connection->table($table)->useWritePdo();
        $evidence = self::evidence($connection, $table);

        foreach (self::chainPartitionsToVerify($activityRows, $evidence) as $chainKey) {
            $chainName = $chainKey ?? 'instance';
            $previous = null;
            $chainEvidence = (clone $evidence)->where('chain_partition', $chainKey ?? '');
            $historicalBreak = (clone $chainEvidence)->where('kind', self::HISTORICAL_BREAK)->min('first_position');
            $acknowledgedBreaks = (clone $chainEvidence)->where('kind', self::ACKNOWLEDGED_BREAK)->lazyById(self::CHUNK_SIZE, 'first_position');
            $historicalRows = [];
            $pendingGaps = [];

            if ($allowsHistoricalFindings) {
                // Rows the migration recorded as damaged still have to link into the chain, which keeps going past them.
                foreach ((clone $chainEvidence)->where('kind', self::HISTORICAL_BREAK)->lazyById(self::CHUNK_SIZE, 'first_position') as $finding) {
                    if (! self::hasAuthenticReceipt($finding, $hashes)) {
                        $report['breaks'][$chainName] ??= 'seal position '.self::text($finding->first_position).': the historical break record does not verify';
                    }

                    $historicalRows[] = (int) self::text($finding->first_position);
                }

                $historicalBreak = null;
            }

            $positionedChain = self::withoutHistoricalRows(self::positionedChain($connection->table($table)->useWritePdo(), $chainKey), $table);

            foreach (ActivityPageService::rows((clone $positionedChain)->whereNotNull('chain_position'), self::personalColumns(), 'chain_position') as $row) {
                if ($historicalBreak !== null && $row->chain_position >= $historicalBreak) {
                    break;
                }

                $isHistorical = in_array((int) self::text($row->chain_position), $historicalRows, true);
                $break = self::rowBreak($row, $previous, $chainEvidence, $erasedRowDigests, $hashes, $report['gaps'], $report['historical_gaps'], $isHistorical, $pendingGaps);

                if ($break !== null) {
                    $report['breaks'][$chainName] ??= 'row '.self::text($row->public_id).': '.$break;

                    break;
                }

                $report['verified']++;
                $previous = $row;
            }

            if ($historicalBreak !== null) {
                $report['breaks'][$chainName] ??= 'seal position '.self::text($historicalBreak).': historical break recorded during migration';
            }

            foreach ($pendingGaps as $gap) {
                $report['reviews'][$chainName][] = [
                    'organisation_id' => $chainKey,
                    'first_position' => (int) self::text($gap->first_position),
                    'last_position' => (int) self::text($gap->last_position),
                    'predates_retention_floors' => self::utc($gap->created_at)->isBefore($longestRetentionFloor),
                ];
            }

            // An upgrade from a release without chain evidence initialises each chain once; any other one rebuilt its evidence.
            foreach ((clone $chainEvidence)->whereIn('kind', self::CHAIN_RECORD_KINDS)->lazyById(ActivityPageService::maxRows(), 'first_position') as $record) {
                if (! self::hasAuthenticReceipt($record, $hashes)) {
                    $report['breaks'][$chainName] ??= 'the chain start or initialisation record does not verify';

                    continue;
                }

                $createdAt = self::utc($record->created_at);
                $entry = ['organisation_id' => $chainKey, 'sequence' => (int) self::text($record->first_position) - self::CHAIN_RECORD_POSITION_FLOOR, 'created_at' => $createdAt->format('Y-m-d\\TH:i:s\\Z')];

                if ($record->kind === self::CHAIN_START) {
                    $report['starts'][$chainName][] = $entry;

                    continue;
                }

                $entry['is_acknowledged'] = $record->kind === self::ACKNOWLEDGED_INITIALISATION;
                $report['initialisations'][$chainName][] = $entry;

                if (! $entry['is_acknowledged']) {
                    $report['warnings'][] = "chain {$chainName}: chain evidence initialised at {$entry['created_at']} (sequence {$entry['sequence']}) awaits review";
                }
            }

            foreach ($acknowledgedBreaks as $acknowledgedBreak) {
                if ($hashes->verifies(self::text($acknowledgedBreak->digest), self::evidencePayload($acknowledgedBreak), self::signedAt($acknowledgedBreak))) {
                    $report['warnings'][] = "chain {$chainName}: acknowledged historical break at seal position ".self::text($acknowledgedBreak->first_position);
                }
            }

            if (! isset($report['breaks'][$chainName])) {
                $incomplete = (clone $positionedChain)->whereNotNull('content_hash')->whereNull('chain_position')->value('public_id');

                if ($incomplete !== null) {
                    $report['breaks'][$chainName] = sprintf('row %s: incomplete chain position', self::text($incomplete));
                } else {
                    $checkpoint = (clone $chainEvidence)->where('first_position', self::CHECKPOINT_POSITION)->first();

                    if ($checkpoint === null && ($previous !== null || $chainEvidence->exists())) {
                        $report['breaks'][$chainName] = 'the seal checkpoint is missing';
                    } elseif ($checkpoint !== null && ! self::hasValidCheckpoint($chainEvidence, $checkpoint, $previous, $hashes, $allowsHistoricalFindings)) {
                        $report['breaks'][$chainName] = 'the end of the chain does not match its seal checkpoint';
                    } elseif ($checkpoint !== null && (int) self::text($checkpoint->last_position) > (int) self::text($previous?->chain_position)) {
                        // Classify only the interval the checkpoint check verified.
                        self::countGap((clone $chainEvidence)->where('first_position', '>', $previous->chain_position ?? self::CHECKPOINT_POSITION)->where('first_position', '<=', $checkpoint->last_position), $report['gaps'], $report['historical_gaps']);
                    }
                }
            }

            $unsealedRows = self::chain($connection->table($table)->useWritePdo(), $chainKey)->whereNull('content_hash')
                ->where('created_at', '<', $activityModel->fromDateTime($now->copy()->subMinutes(self::UNSEALED_WARNING_MINUTES)))
                ->count();

            if ($unsealedRows > 0) {
                $report['warnings'][] = "chain {$chainName}: {$unsealedRows} unsealed rows older than ".self::UNSEALED_WARNING_MINUTES.' minutes';
            }
        }

        return $report;
    }

    /**
     * @param  array<string, array{digest: string, organisation_id: ?string}>  $erasedRowDigests
     * @param  list<stdClass>  $pendingGaps
     */
    private static function rowBreak(stdClass $row, ?stdClass $previous, Builder $evidence, array $erasedRowDigests, ActivityHashService $hashes, int &$gaps, int &$historicalGaps, bool $isHistorical, array &$pendingGaps): ?string
    {
        $expectedPosition = (int) self::text($previous?->chain_position) + 1;
        $position = (int) self::text($row->chain_position);

        if ($row->previous_hash !== $previous?->content_hash || $position !== $expectedPosition) {
            if (! self::prunedThrough($evidence, $previous, $position - 1, $row->previous_hash, $hashes, true)) {
                return $previous === null ? 'the start of the chain is missing' : 'previous_hash does not link to row '.self::text($previous->public_id);
            }

            // A signed migration inventory that links on both sides awaits a trusted review: it is reported apart from breaks.
            $range = (clone $evidence)->whereBetween('first_position', [$expectedPosition, $position - 1]);

            foreach ((clone $range)->where('kind', self::HISTORICAL_GAP)->lazyById(ActivityPageService::maxRows(), 'first_position') as $gap) {
                $pendingGaps[] = $gap;
            }

            self::countGap($range, $gaps, $historicalGaps);
        }

        if ($isHistorical) {
            return null;
        }

        if (! $hashes->verifies(self::text($row->content_hash), self::contentPayload($row), self::signedAt($row))) {
            return 'content_hash does not match the row';
        }

        if (! self::hasAuthenticRetention($row, $hashes)) {
            return 'retention policy inputs do not match the signed row';
        }

        $erasureProof = $erasedRowDigests[self::text($row->public_id)] ?? null;

        if ($erasureProof !== null) {
            $organisationId = $erasureProof['organisation_id'];

            if ($organisationId !== null && ($row->chain_key !== $organisationId || $row->organisation_id !== $organisationId)) {
                return 'erasure proof belongs to a different organisation chain';
            }

            if (! $hashes->verifies($erasureProof['digest'], self::erasedRowPayload($row), self::signedAt($row))) {
                return 'retained evidence changed after erasure';
            }
        }

        if ($row->personal_salt === null) {
            return $erasureProof === null ? 'personal_salt was removed without a recorded erasure' : null;
        }

        return $hashes->verifies(self::text($row->personal_digest), self::personalPayload($row), self::signedAt($row))
            ? null
            : 'personal data changed after the row was sealed';
    }

    /**
     * Rechecks eligible rows under lock. A failing partition contributes neither deletions nor receipts.
     *
     * @param  array<string, true>  $failedPartitions
     */
    public static function prune(Builder $eligible, RetentionPurgeService $policy, array &$failedPartitions): int
    {
        $connection = $eligible->getConnection();
        $table = Activity::newConfiguredModel()->getTable();

        return $connection->transaction(function () use ($eligible, $policy, $connection, $table, &$failedPartitions): int {
            $rows = (clone $eligible)->orderBy('chain_partition')->orderBy('chain_position')->lockForUpdate()
                ->get(['id', 'content_hash', 'previous_hash', 'retain_until', 'retention_digest', ...self::contentColumns()]);

            if ($rows->isEmpty()) {
                return 0;
            }

            $hashes = ActivityHashService::fromConfig(app(ConfigRepository::class));
            $ranges = [];
            $checkedPartitions = [];
            $changedHolds = [];
            $cutoffs = [];
            $ids = [];

            foreach ($rows as $row) {
                $partition = self::text($row->chain_key);

                if (isset($failedPartitions[$partition])) {
                    continue;
                }

                if ($row->chain_position === null && $row->content_hash === null) {
                    if ($row->retention_digest !== null && ! self::hasAuthenticRetention($row, $hashes)) {
                        $failedPartitions[$partition] = true;
                    } else {
                        $ids[$partition][] = self::text($row->id);
                    }

                    continue;
                }

                if ($row->chain_position === null || ! self::hasAuthenticContent($row, $hashes)
                    || ! self::hasAuthenticRetention($row, $hashes)) {
                    $failedPartitions[$partition] = true;

                    continue;
                }

                if (! self::canPruneSealedRow($connection, $table, $row, $policy, $hashes, $cutoffs, $failedPartitions)) {
                    continue;
                }

                $position = (int) self::text($row->chain_position);

                if (! isset($checkedPartitions[$partition])) {
                    $checkpoint = self::validatedCheckpoint($connection, $table, $partition, $hashes);

                    if ($checkpoint === null) {
                        $failedPartitions[$partition] = true;

                        continue;
                    }

                    $checkedPartitions[$partition] = $checkpoint;
                }

                $ids[$partition][] = self::text($row->id);

                if ($row->retain_until !== null) {
                    $changedHolds[$partition] = $checkedPartitions[$partition];
                }

                $range = end($ranges);

                if ($range !== false && $range->chain_partition === $partition && $range->last_position + 1 === $position && $range->content_hash === $row->previous_hash) {
                    $range->last_position = $position;
                    $range->content_hash = $row->content_hash;
                    $range->created_at = $row->created_at;
                } else {
                    $ranges[] = (object) [
                        'activity_table' => $table,
                        'chain_partition' => $partition,
                        'first_position' => $position,
                        'last_position' => $position,
                        'previous_hash' => $row->previous_hash,
                        'content_hash' => $row->content_hash,
                        'created_at' => $row->created_at,
                    ];
                }
            }

            $deletableIds = array_merge(...array_values(array_diff_key($ids, $failedPartitions)));
            $removed = $deletableIds === [] ? 0 : (clone $eligible)->whereIn('id', $deletableIds)->delete();

            if ($removed !== count($deletableIds)) {
                throw new RuntimeException('Audit retention could not account for every selected row.');
            }

            foreach ($ranges as $range) {
                if (isset($failedPartitions[$range->chain_partition])) {
                    continue;
                }

                $connection->table(self::EVIDENCE_TABLE)->insert([
                    ...(array) $range,
                    'digest' => $hashes->hash(self::evidencePayload($range)),
                ]);
            }

            foreach (array_diff_key($changedHolds, $failedPartitions) as $partition => $checkpoint) {
                self::refreshCheckpoint($connection, $table, (string) $partition, $checkpoint, $hashes);
            }

            return $removed;
        }, attempts: 3);
    }

    /**
     * @param  array<string, ?stdClass>  $cutoffs  Authenticated rank boundaries, per log and transaction
     * @param  array<string, true>  $failedPartitions
     */
    private static function canPruneSealedRow(ConnectionInterface $connection, string $table, stdClass $row, RetentionPurgeService $policy, ActivityHashService $hashes, array &$cutoffs, array $failedPartitions): bool
    {
        $logName = is_string($row->log_name) ? $row->log_name : null;
        $keepLatest = $policy->policyFor($logName)->keepLatest;

        if ($keepLatest === 0) {
            return true;
        }

        $logKey = $logName ?? "\0";

        if (! array_key_exists($logKey, $cutoffs)) {
            // shortcut: keep_latest witnesses are bounded by the configured keep count, upgrade if that setting can exceed a safe page.
            $witnesses = self::withoutHistoricalRows($connection->table($table)->useWritePdo(), $table)
                ->whereNotIn('chain_partition', array_keys($failedPartitions))->where('log_name', $logName)
                ->whereNotNull('chain_position')->whereNotNull('content_hash')->where('is_erasure_record', false)
                ->orderByDesc('created_at')->orderByDesc('id')->limit($keepLatest)->lockForUpdate()
                ->get(self::retentionColumns());

            $cutoffs[$logKey] = $witnesses->count() === $keepLatest
                && $witnesses->every(fn (stdClass $witness): bool => self::hasAuthenticRetention($witness, $hashes))
                ? $witnesses->last()
                : null;
        }

        $cutoff = $cutoffs[$logKey];

        return $cutoff !== null && ($row->created_at < $cutoff->created_at
            || ($row->created_at === $cutoff->created_at && $row->id < $cutoff->id));
    }

    private static function evidence(ConnectionInterface $connection, string $table): Builder
    {
        return $connection->table(self::EVIDENCE_TABLE)->useWritePdo()->where('activity_table', $table);
    }

    /**
     * Partitions the retention job leaves alone until a trusted review: a recorded
     * historical break, or a historical gap or chain initialisation that has not been acknowledged.
     *
     * @return array<string, true>
     */
    public static function blockedPartitions(ConnectionInterface $connection, string $table): array
    {
        // shortcut: the blocked partition map grows with historical evidence, upgrade when the public return can no longer hold every partition.
        $partitions = [];

        foreach (ActivityPageService::distinctPages(self::evidence($connection, $table)->whereIn('kind', [self::HISTORICAL_BREAK, self::HISTORICAL_GAP, self::INITIALISATION]), 'chain_partition') as $page) {
            foreach ($page as $partition) {
                $partitions[self::text($partition)] = true;
            }
        }

        return $partitions;
    }

    /** Preserve damaged rows, including after their signed acknowledgement. */
    public static function withoutHistoricalRows(Builder $rows, string $table): Builder
    {
        $breaks = self::evidence($rows->getConnection(), $table)->where('kind', self::ACKNOWLEDGED_BREAK)
            ->whereColumn(self::EVIDENCE_TABLE.'.chain_partition', $table.'.chain_partition')
            ->whereColumn(self::EVIDENCE_TABLE.'.first_position', $table.'.chain_position');

        return $rows->whereNotExists($breaks);
    }

    /** Find damaged partitions even when they have nothing new to seal. */
    private static function withoutCheckpoint(ConnectionInterface $connection, string $table): Builder
    {
        $checkpoint = self::evidence($connection, $table)->where('first_position', self::CHECKPOINT_POSITION)
            ->whereColumn(self::EVIDENCE_TABLE.'.chain_partition', $table.'.chain_partition');

        return $connection->table($table)->useWritePdo()->whereNotNull('chain_position')->whereNotExists($checkpoint);
    }

    private static function head(ConnectionInterface $connection, string $table, ?string $chainKey): ?stdClass
    {
        return self::withoutHistoricalRows(self::positionedChain($connection->table($table), $chainKey), $table)
            ->whereNotNull('chain_position')->orderByDesc('chain_position')->lockForUpdate()
            ->first(['content_hash', 'previous_hash', ...self::contentColumns()]);
    }

    private static function requireCheckpoint(ConnectionInterface $connection, string $table, string $partition, ActivityHashService $hashes): stdClass
    {
        return self::validatedCheckpoint($connection, $table, $partition, $hashes)
            ?? throw new RuntimeException('The audit chain seal checkpoint failed verification. Run audit:verify for findings.');
    }

    private static function validatedCheckpoint(ConnectionInterface $connection, string $table, string $partition, ActivityHashService $hashes): ?stdClass
    {
        $evidence = self::evidence($connection, $table)->where('chain_partition', $partition);
        $checkpoint = (clone $evidence)->where('first_position', self::CHECKPOINT_POSITION)->lockForUpdate()->first();
        $head = self::head($connection, $table, $partition === '' ? null : $partition);

        return $checkpoint !== null && self::hasValidCheckpoint($evidence, $checkpoint, $head, $hashes) ? $checkpoint : null;
    }

    private static function saveCheckpoint(ConnectionInterface $connection, string $table, string $partition, int $position, string $contentHash, string $createdAt, ActivityHashService $hashes): void
    {
        $identity = ['activity_table' => $table, 'chain_partition' => $partition, 'first_position' => self::CHECKPOINT_POSITION];
        $state = ['last_position' => $position, 'previous_hash' => null, 'content_hash' => $contentHash, 'created_at' => $createdAt,
            'holds_digest' => $hashes->hash(self::checkpointManifest($connection, $table, $partition))];

        $connection->table(self::EVIDENCE_TABLE)->upsert([
            [...$identity, ...$state, 'digest' => $hashes->hash(self::evidencePayload((object) [...$identity, ...$state]))],
        ], array_keys($identity), [...array_keys($state), 'digest']);
    }

    private static function refreshCheckpoint(ConnectionInterface $connection, string $table, string $partition, stdClass $checkpoint, ActivityHashService $hashes): void
    {
        self::saveCheckpoint($connection, $table, $partition, (int) self::text($checkpoint->last_position), self::text($checkpoint->content_hash), self::text($checkpoint->created_at), $hashes);
    }

    /** @return Generator<string> Expired holds stay covered until deletion; historical breaks and chain records stay covered after acknowledgement. */
    private static function checkpointManifest(ConnectionInterface $connection, string $table, string $partition): Generator
    {
        yield "audit-holds:v1\n";

        $holds = $connection->table($table)->useWritePdo()->where('chain_partition', $partition)
            ->whereNotNull('retain_until')->whereNotNull('chain_position')->whereNotNull('retention_digest')
            ->select(['id', 'public_id', 'retain_until', 'retention_digest']);

        foreach ($holds->lazyById(self::CHUNK_SIZE) as $hold) {
            yield from self::payload($hold, ['id', 'public_id', 'retain_until', 'retention_digest']);
            yield "\n";
        }

        $breaks = self::evidence($connection, $table)->where('chain_partition', $partition)
            ->whereIn('kind', [self::HISTORICAL_BREAK, self::ACKNOWLEDGED_BREAK, ...self::CHAIN_RECORD_KINDS]);

        foreach ($breaks->lazyById(self::CHUNK_SIZE, 'first_position') as $break) {
            yield from self::evidencePayload($break);
            yield "\n";
            yield from self::payload($break, ['digest']);
            yield "\n";
        }
    }

    private static function hasAuthenticCheckpoint(Builder $evidence, stdClass $checkpoint, ActivityHashService $hashes): bool
    {
        try {
            return $hashes->verifies(self::text($checkpoint->digest), self::evidencePayload($checkpoint), self::signedAt($checkpoint))
                && $hashes->verifies(self::text($checkpoint->holds_digest), self::checkpointManifest($evidence->getConnection(), self::text($checkpoint->activity_table), self::text($checkpoint->chain_partition)), self::signedAt($checkpoint));
        } catch (InvalidFormatException) {
            return false;
        }
    }

    private static function hasValidCheckpoint(Builder $evidence, stdClass $checkpoint, ?stdClass $head, ActivityHashService $hashes, bool $allowsHistoricalFindings = false): bool
    {
        if ($allowsHistoricalFindings) {
            $lastPosition = (int) self::text($checkpoint->last_position);
            // The migration anchors a damaged head with an empty content hash.
            $hasHistoricalHead = $checkpoint->content_hash === '' && (int) self::text($head?->chain_position) === $lastPosition
                && (clone $evidence)->where('kind', self::HISTORICAL_BREAK)->where('first_position', $lastPosition)->exists();

            return self::hasAuthenticCheckpoint($evidence, $checkpoint, $hashes)
                && ($hasHistoricalHead || self::prunedThrough($evidence, $head, $lastPosition, $checkpoint->content_hash, $hashes, true));
        }

        return ! (clone $evidence)->where('kind', self::HISTORICAL_BREAK)->exists()
            && self::hasAuthenticCheckpoint($evidence, $checkpoint, $hashes)
            && self::prunedThrough($evidence, $head, (int) self::text($checkpoint->last_position), $checkpoint->content_hash, $hashes);
    }

    /** Historical evidence, reviewed or not, is counted apart from retention receipts, in the row and the checkpoint walk alike. */
    private static function countGap(Builder $receipts, int &$gaps, int &$historicalGaps): void
    {
        if ((clone $receipts)->whereIn('kind', [self::HISTORICAL_GAP, self::ACKNOWLEDGED_GAP, self::ACKNOWLEDGED_BREAK])->exists()) {
            $historicalGaps++;
        } else {
            $gaps++;
        }
    }

    /** Match every position and both ends of a pruned interval to the chain being verified. */
    private static function prunedThrough(Builder $evidence, ?stdClass $previous, int $endPosition, mixed $endHash, ActivityHashService $hashes, bool $allowsHistoricalGaps = false): bool
    {
        $position = (int) self::text($previous?->chain_position);
        $contentHash = $previous?->content_hash;
        $followsAcknowledgedBreak = false;

        if ($position < $endPosition) {
            $receipts = (clone $evidence)->whereBetween('first_position', [$position + 1, $endPosition])
                ->lazyById(self::CHUNK_SIZE, 'first_position');

            foreach ($receipts as $receipt) {
                $isAcknowledgedBreak = $receipt->kind === self::ACKNOWLEDGED_BREAK;

                if ((int) self::text($receipt->first_position) !== $position + 1
                    || (! $followsAcknowledgedBreak && ! $isAcknowledgedBreak && $receipt->previous_hash !== $contentHash)
                    || ! in_array($receipt->kind, $allowsHistoricalGaps ? [null, self::HISTORICAL_GAP, self::ACKNOWLEDGED_GAP, self::ACKNOWLEDGED_BREAK] : [null, self::ACKNOWLEDGED_GAP, self::ACKNOWLEDGED_BREAK], true)
                    || ! $hashes->verifies(self::text($receipt->digest), self::evidencePayload($receipt), self::signedAt($receipt))) {
                    return false;
                }

                $position = (int) self::text($receipt->last_position);
                $contentHash = $receipt->content_hash;
                $followsAcknowledgedBreak = $isAcknowledgedBreak;
            }
        }

        return $position === $endPosition && ($followsAcknowledgedBreak || $contentHash === $endHash);
    }

    /** @return Generator<string> */
    private static function evidencePayload(stdClass $receipt): Generator
    {
        yield "audit-chain-evidence:v1\n";
        yield from self::payload($receipt, ['activity_table', 'chain_partition', 'first_position', 'last_position', 'previous_hash', 'content_hash', 'created_at', 'kind', 'holds_digest']);
    }

    /**
     * Writes authenticated proof of the rows as stored after scrubbing, in the
     * same transaction. The database may normalise JSON on write. The proof
     * holds row UUIDs and digests, and survives pruning so held rows never
     * outlive their proof.
     *
     * Without `$organisationId` the proof belongs to the instance. A table whose
     * `organisation_id` is NOT NULL refuses such a proof, so there each row is
     * proved in the chain of its own organisation.
     *
     * @param  list<string>  $anonymisedPublicIds
     */
    public static function recordErasure(ConnectionInterface $connection, string $table, ConfigRepository $config, array $anonymisedPublicIds, ?string $organisationId = null): void
    {
        $activityModel = Activity::newConfiguredModel();
        $now = Carbon::now('UTC');
        $retainUntil = $now->copy()->addDays(RetentionPurgeService::fromConfig($config)->securityRetentionDays);

        $hashes = ActivityHashService::fromConfig($config);

        $connection->transaction(function () use ($activityModel, $connection, $table, $hashes, $now, $retainUntil, $anonymisedPublicIds, $organisationId): void {
            foreach (self::proofBatches($connection, $activityModel, $anonymisedPublicIds, $organisationId) as [$organisationId, $publicIds]) {
                $erasedRows = [];

                $rows = $connection->table($table)->useWritePdo()->whereIn('public_id', $publicIds)->select(['id', 'public_id', ...self::personalColumns()]);

                foreach (ActivityPageService::rows($rows, self::personalColumns()) as $row) {
                    $erasedRows[] = [self::text($row->public_id), $hashes->hash(self::erasedRowPayload($row))];
                }

                $properties = [self::ERASED_ROWS_PROPERTY => $erasedRows];

                if ($organisationId !== null) {
                    // The authenticated properties carry the scope even before the record is sealed.
                    $properties[self::ERASURE_ORGANISATION_PROPERTY] = $organisationId;
                }

                $record = [
                    'personal_salt' => bin2hex(random_bytes(16)),
                    'public_id' => Str::uuid7()->toString(),
                    'log_name' => self::ERASURE_LOG_NAME,
                    'event' => self::ERASURE_EVENT,
                    'description' => 'Activity rows anonymised',
                    'properties' => json_encode($properties, JSON_THROW_ON_ERROR),
                    'organisation_id' => $organisationId,
                    'chain_key' => $organisationId,
                    'schema_version' => Activity::currentSchemaVersion(),
                    'is_erasure_record' => true,
                    'retain_until' => $activityModel->fromDateTime($retainUntil),
                    'created_at' => $activityModel->fromDateTime($now),
                    'updated_at' => $activityModel->fromDateTime($now),
                ];
                // Authenticate the database-assigned order before any verifier or seal can read the proof.
                $record['id'] = $connection->table($table)->insertGetId($record);
                $connection->table($table)->where('id', $record['id'])->update([
                    'personal_digest' => $hashes->hash(self::personalPayload((object) $record)),
                ]);
            }
        });
    }

    /**
     * One batch per proof row: its organisation (null = the instance) and the rows it covers.
     *
     * @param  list<string>  $publicIds
     * @return Generator<int, array{?string, list<string>}>
     */
    private static function proofBatches(ConnectionInterface $connection, Activity $activityModel, array $publicIds, ?string $organisationId): Generator
    {
        $table = $activityModel->getTable();
        $isOwnOrganisationRequired = $organisationId === null && $publicIds !== []
            && ! array_column($activityModel->getConnection()->getSchemaBuilder()->getColumns($table), 'nullable', 'name')['organisation_id'];

        foreach (array_chunk($publicIds, self::ERASED_ROWS_PER_RECORD) as $chunk) {
            if ($isOwnOrganisationRequired) {
                $rows = $connection->table($table)->useWritePdo()->whereIn('public_id', $chunk)->get(['public_id', 'organisation_id']);

                foreach ($rows->groupBy('organisation_id') as $ownRows) {
                    /** @var string $ownOrganisationId a NOT NULL uuid column here */
                    $ownOrganisationId = $ownRows->value('organisation_id');
                    /** @var list<string> $ownPublicIds public_id is a non-null uuid column */
                    $ownPublicIds = $ownRows->pluck('public_id')->all();

                    yield [$ownOrganisationId, $ownPublicIds];
                }
            } else {
                yield [$organisationId, $chunk];
            }
        }
    }

    /**
     * Reads proofs before checking released digests. A marked row with an
     * invalid proof remains reportable even if it never joins a chain.
     *
     * @param  array<string, string>  $breaks
     * @return array<string, array{digest: string, organisation_id: ?string}>
     */
    private function erasedRowDigests(ConnectionInterface $connection, string $table, ActivityHashService $hashes, array &$breaks): array
    {
        // shortcut: the erasure-proof digest map grows with erased public ids, upgrade when verification can no longer hold every proved row.
        $erasedRowDigests = [];
        $records = ActivityPageService::rows($connection->table($table)->useWritePdo()->where('is_erasure_record', true), self::personalColumns());

        foreach ($records as $record) {
            $chainName = self::text($record->chain_key ?? 'instance');
            $recordId = self::text($record->public_id);

            if (! self::hasAuthenticatedErasureProof($record, $hashes)) {
                $breaks[$chainName] ??= "row {$recordId}: unauthenticated audit erasure record";

                continue;
            }

            $recordDigests = self::readErasedRowDigests($record);

            if ($recordDigests === null) {
                $breaks[$chainName] ??= "row {$recordId}: malformed audit erasure record";

                continue;
            }

            /** @var string|null $recordOrganisationId The authenticated proof scope matches the nullable UUID column. */
            $recordOrganisationId = $record->organisation_id;

            foreach ($recordDigests as $publicId => $digest) {
                // A later subject's erasure may legitimately change the same evidence.
                $erasedRowDigests[$publicId] = ['digest' => $digest, 'organisation_id' => $recordOrganisationId];
            }
        }

        return $erasedRowDigests;
    }

    /** @return array<string, string>|null A proof with a malformed entry is unusable as a whole. */
    private static function readErasedRowDigests(stdClass $record): ?array
    {
        $entries = data_get(json_decode(self::text($record->properties)), self::ERASED_ROWS_PROPERTY);

        if (! is_array($entries)) {
            return null;
        }

        $digests = [];

        foreach ($entries as $entry) {
            if (! is_array($entry) || count($entry) !== 2) {
                return null;
            }

            [$publicId, $digest] = $entry;

            if (! is_string($publicId) || ! is_string($digest)) {
                return null;
            }

            $digests[$publicId] = $digest;
        }

        return $digests;
    }

    /**
     * Bind the post-scrub digest to the row UUID under its own domain.
     *
     * @return Generator<string>
     */
    private static function erasedRowPayload(stdClass $row): Generator
    {
        yield "erased-row:v1\n";
        yield from self::payload($row, ['public_id', ...self::personalColumns()]);
    }

    private static function hasAuthenticatedErasureProof(stdClass $record, ActivityHashService $hashes): bool
    {
        $organisationId = data_get(json_decode(self::text($record->properties)), self::ERASURE_ORGANISATION_PROPERTY);

        return $record->organisation_id === $organisationId
            && $record->chain_key === $organisationId
            && $record->log_name === self::ERASURE_LOG_NAME
            && $record->event === self::ERASURE_EVENT
            && $record->causer_type === null
            && $hashes->verifies(self::text($record->personal_digest), self::personalPayload($record), self::signedAt($record));
    }

    private static function chain(Builder $query, ?string $chainKey): Builder
    {
        return $chainKey === null ? $query->whereNull('chain_key') : $query->where('chain_key', $chainKey);
    }

    /** The generated partition maps the instance chain to a non-null unique index key. */
    private static function positionedChain(Builder $query, ?string $chainKey): Builder
    {
        return $query->where('chain_partition', $chainKey ?? '');
    }

    /** @return Generator<string> */
    private static function contentPayload(stdClass $row): Generator
    {
        yield self::text($row->previous_hash)."\n";
        yield from self::payload($row, self::contentColumns());
    }

    /** @return Generator<string> */
    private static function personalPayload(stdClass $row): Generator
    {
        if ($row->is_erasure_record) {
            // Bind the proof to both its UUID and the database id that orders it against earlier proofs.
            // Database engines can rewrite JSON whitespace between the insert and the seal.
            $canonicalRecord = clone $row;
            $canonicalRecord->properties = json_encode(json_decode(self::text($row->properties)), JSON_THROW_ON_ERROR);

            yield sprintf("erasure-record:v1\n%s\n%s\n", self::text($row->public_id), self::text($row->personal_salt));
            yield from self::payload($canonicalRecord, ['id', ...self::personalColumns()]);

            return;
        }

        yield self::text($row->personal_salt)."\n";
        yield from self::payload($row, self::personalColumns());
    }

    /**
     * `name=N` for null, `name=S<bytes>:<value>` otherwise, one per line in a
     * fixed order. Dates are normalised to UTC seconds and numbers to their
     * decimal text, so every engine yields the same payload. A value is a part
     * of its own, because an entry of many megabytes must not be copied.
     *
     * @param  list<string>  $columns
     * @return Generator<string>
     */
    private static function payload(stdClass $row, array $columns): Generator
    {
        $separator = '';

        foreach ($columns as $column) {
            $value = $row->{$column} ?? null;

            if ($value !== null) {
                $value = match ($column) {
                    'created_at', 'previous_created_at', 'retain_until' => self::utc($value)->format('Y-m-d H:i:s'),
                    'is_erasure_record' => $value ? '1' : '0',
                    default => self::text($value),
                };
            }

            yield $separator.$column.'='.($value === null ? 'N' : 'S'.strlen($value).':');
            yield $value ?? '';
            $separator = "\n";
        }
    }

    /** The date an entry signs. A missing one reads as now, after every past retirement of a key. */
    private static function signedAt(stdClass $entry): Carbon
    {
        return self::utc($entry->created_at ?? null);
    }

    private static function utc(mixed $value): Carbon
    {
        return Carbon::parse(self::text($value), 'UTC');
    }

    private static function text(mixed $value): string
    {
        // A non-scalar (only ever null here) reads as the empty string.
        return (string) (is_scalar($value) ? $value : null);
    }

    /**
     * Unsealed partitions first, then partitions that still lack a checkpoint.
     * Each source is read in distinct pages so a large tenant set never lands
     * in one PHP collection.
     *
     * @return Generator<int, string|null>
     */
    private static function chainPartitionsToSeal(Builder $unsealedRows, Builder $missingCheckpointRows): Generator
    {
        foreach (ActivityPageService::distinctPages($unsealedRows, 'chain_partition') as $page) {
            foreach ($page as $partition) {
                yield $partition === '' || $partition === null ? null : $partition;
            }
        }

        foreach (ActivityPageService::distinctPages($missingCheckpointRows, 'chain_partition') as $page) {
            foreach ($page as $partition) {
                $chainKey = $partition === '' || $partition === null ? null : $partition;
                $stillUnsealed = (clone $unsealedRows);

                if ($chainKey === null) {
                    $stillUnsealed->whereNull('chain_key');
                } else {
                    $stillUnsealed->where('chain_key', $chainKey);
                }

                // The first source already sealed this partition, or left it failed and unsealed.
                if (! $stillUnsealed->exists()) {
                    yield $chainKey;
                }
            }
        }
    }

    /**
     * Activity partitions first, then evidence partitions whose rows are gone.
     *
     * @return Generator<int, string|null>
     */
    private static function chainPartitionsToVerify(Builder $activityRows, Builder $evidence): Generator
    {
        foreach (ActivityPageService::distinctPages($activityRows, 'chain_partition') as $page) {
            foreach ($page as $partition) {
                yield $partition === '' || $partition === null ? null : $partition;
            }
        }

        foreach (ActivityPageService::distinctPages($evidence, 'chain_partition') as $page) {
            foreach ($page as $partition) {
                $chainPartition = self::text($partition);

                if (! (clone $activityRows)->where('chain_partition', $chainPartition)->exists()) {
                    yield $chainPartition === '' ? null : $chainPartition;
                }
            }
        }
    }
}
