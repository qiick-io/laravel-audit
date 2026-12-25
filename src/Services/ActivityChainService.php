<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Closure;
use Generator;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\DeadlockException;
use Illuminate\Database\Query\Builder;
use Illuminate\Database\QueryException;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Qiick\Audit\Models\Activity;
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
 *   `anonymised_at`, `retain_until` and `updated_at` stay outside: erasure
 *   and legal holds change them legitimately.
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

    public const string ERASED_IDS_PROPERTY = 'anonymised_public_ids';

    public const string ERASED_ROWS_PROPERTY = 'anonymised_rows';

    public const string ERASURE_ORGANISATION_PROPERTY = 'erasure_organisation_id';

    /** Erased rows listed per erasure record, so each JSON document has a bounded size. */
    public const int ERASED_ROWS_PER_RECORD = 1000;

    private const int CHUNK_SIZE = 500;

    /**
     * Columns that never change after the write and identify no person.
     *
     * @return list<string>
     */
    private static function contentColumns(): array
    {
        return ['public_id', 'log_name', 'event', 'subject_type', 'causer_type', 'organisation_id', 'schema_version', 'chain_key', 'chain_position', 'previous_created_at', 'batch_uuid', 'created_at', 'is_erasure_record', 'personal_digest'];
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

        $chainKeys = $connection->table($table)->useWritePdo()
            ->whereNull('content_hash')->where('created_at', '<=', $activityModel->fromDateTime($cutoff))
            ->distinct()->pluck('chain_key')->all();

        foreach ($chainKeys as $chainKey) {
            $chainKey = is_string($chainKey) ? $chainKey : null;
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
        $head = self::positionedChain($connection->table($table), $chainKey)
            ->whereNotNull('chain_position')->orderByDesc('chain_position')->lockForUpdate()
            ->first(['content_hash', 'previous_hash', ...self::contentColumns()]);

        if ($head !== null && ! $hashes->verifies(self::text($head->content_hash), self::contentPayload($head))) {
            return null;
        }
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

        $previousHash = $head?->content_hash;
        $previousCreatedAt = $head?->created_at;
        $chainPosition = (int) self::text($head?->chain_position);

        // Advance over skipped rows for this run without modifying the evidence.
        $progress['after_id'] = count($ids) === self::CHUNK_SIZE ? self::text(end($ids)) : null;

        foreach (ActivityPageService::rows($rows, self::personalColumns()) as $row) {
            if ($row->is_erasure_record && ! self::hasAuthenticatedErasureProof($row, $hashes)) {
                $progress['skipped']++;

                continue;
            }

            if (self::utc($row->created_at)->isAfter($cutoff)) {
                $progress['after_id'] = null;

                break;
            }

            if (! $row->is_erasure_record) {
                $row->personal_salt = bin2hex(random_bytes(16));
                $row->personal_digest = $hashes->hash(self::personalPayload($row));
            }

            $row->previous_hash = $previousHash;
            $row->previous_created_at = $previousCreatedAt;
            $row->chain_position = ++$chainPosition;
            $row->content_hash = $hashes->hash(self::contentPayload($row));

            $connection->table($table)->where('id', $row->id)->whereNull('content_hash')->update([
                'personal_salt' => $row->personal_salt,
                'personal_digest' => $row->personal_digest,
                'previous_hash' => $row->previous_hash,
                'previous_created_at' => $row->previous_created_at,
                'chain_position' => $row->chain_position,
                'content_hash' => $row->content_hash,
            ]);

            $previousHash = $row->content_hash;
            $previousCreatedAt = $row->created_at;
            $progress['sealed']++;
        }

        return $progress;
    }

    /**
     * Walks every chain end to end. Per chain it reports the first break: a
     * changed row, a personal digest that no longer matches, a salt deleted
     * without a recorded erasure, or a broken link. A link may skip rows only
     * where the last missing predecessor is past the shortest retention
     * floor. A surviving position without a hash fails verification. Unsealed rows
     * older than UNSEALED_WARNING_MINUTES are warnings: audit:seal missed them.
     * The proofs and the rows come from one snapshot, so an erasure or a context
     * expiry that commits meanwhile is no break.
     *
     * @return array{verified: int, gaps: int, breaks: array<string, string>, warnings: list<string>}
     */
    public function verify(ConfigRepository $config): array
    {
        $activityModel = Activity::newConfiguredModel();

        return AuditSnapshotService::read($activityModel->getConnection(), fn (): array => $this->verifySnapshot($activityModel, $config));
    }

    /** @return array{verified: int, gaps: int, breaks: array<string, string>, warnings: list<string>} */
    private function verifySnapshot(Activity $activityModel, ConfigRepository $config): array
    {
        $connection = $activityModel->getConnection();
        $table = $activityModel->getTable();
        $now = Carbon::now('UTC');
        $pruneFloor = $now->copy()->subDays(RetentionPurgeService::fromConfig($config)->retentionDays);
        $hashes = ActivityHashService::fromConfig($config);
        $report = ['verified' => 0, 'gaps' => 0, 'breaks' => [], 'warnings' => []];
        $erasedRowDigests = $this->erasedRowDigests($connection, $table, $hashes, $report['breaks']);

        $chainKeys = $connection->table($table)->useWritePdo()->distinct()->pluck('chain_key')->all();

        foreach ($chainKeys as $chainKey) {
            $chainKey = is_string($chainKey) ? $chainKey : null;
            $chainName = $chainKey ?? 'instance';
            $previous = null;

            $positionedChain = self::positionedChain($connection->table($table)->useWritePdo(), $chainKey);

            foreach (ActivityPageService::rows((clone $positionedChain)->whereNotNull('chain_position'), self::personalColumns(), 'chain_position') as $row) {
                $break = self::rowBreak($row, $previous, $pruneFloor, $erasedRowDigests, $hashes, $report['gaps']);

                if ($break !== null) {
                    $report['breaks'][$chainName] ??= 'row '.self::text($row->public_id).': '.$break;

                    break;
                }

                $report['verified']++;
                $previous = $row;
            }

            if (! isset($report['breaks'][$chainName])) {
                $incomplete = (clone $positionedChain)->whereNotNull('content_hash')->whereNull('chain_position')->value('public_id');

                if ($incomplete !== null) {
                    $report['breaks'][$chainName] = sprintf('row %s: incomplete chain position', self::text($incomplete));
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
     */
    private static function rowBreak(stdClass $row, ?stdClass $previous, Carbon $pruneFloor, array $erasedRowDigests, ActivityHashService $hashes, int &$gaps): ?string
    {
        $expectedPosition = (int) self::text($previous?->chain_position) + 1;

        if ($row->previous_hash !== $previous?->content_hash || (int) self::text($row->chain_position) !== $expectedPosition) {
            // Seal order can differ from creation order. The successor records
            // the creation date of its actual predecessor, even after pruning.
            if ($row->previous_created_at === null || ! self::utc($row->previous_created_at)->isBefore($pruneFloor)) {
                return $previous === null ? 'the start of the chain is missing' : 'previous_hash does not link to row '.self::text($previous->public_id);
            }

            $gaps++;
        }

        if (! $hashes->verifies(self::text($row->content_hash), self::contentPayload($row))) {
            return 'content_hash does not match the row';
        }

        $erasureProof = $erasedRowDigests[self::text($row->public_id)] ?? null;

        if ($erasureProof !== null) {
            $organisationId = $erasureProof['organisation_id'];

            if ($organisationId !== null && ($row->chain_key !== $organisationId || $row->organisation_id !== $organisationId)) {
                return 'erasure proof belongs to a different organisation chain';
            }

            if (! $hashes->verifies($erasureProof['digest'], self::erasedRowPayload($row))) {
                return 'retained evidence changed after erasure';
            }
        }

        if ($row->personal_salt === null) {
            return $erasureProof === null ? 'personal_salt was removed without a recorded erasure' : null;
        }

        return $hashes->verifies(self::text($row->personal_digest), self::personalPayload($row))
            ? null
            : 'personal data changed after the row was sealed';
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
            && $hashes->verifies(self::text($record->personal_digest), self::personalPayload($record));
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
                    'created_at', 'previous_created_at' => self::utc($value)->format('Y-m-d H:i:s'),
                    'is_erasure_record' => $value ? '1' : '0',
                    default => self::text($value),
                };
            }

            yield $separator.$column.'='.($value === null ? 'N' : 'S'.strlen($value).':');
            yield $value ?? '';
            $separator = "\n";
        }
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
}
