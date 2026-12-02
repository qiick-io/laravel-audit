<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use Illuminate\Support\Str;
use Qiick\Audit\Enums\ActivityHashFormatEnum;
use Qiick\Audit\Models\Activity;
use stdClass;

/**
 * The tamper-evident hash chain of activity_log (issue #34, decision
 * 2026-12-01-schema-headroom): one chain per `chain_key` (the organisation,
 * null = the instance), ordered by the internal id.
 *
 * Rows are written without a hash, so an audit write never waits on a chain
 * lock. `audit:seal` (hourly) links every row older than SEAL_DELAY_MINUTES,
 * in id order:
 *
 * - `personal_digest` = tagged SHA-256 of a fresh random `personal_salt` and
 *   the personal columns. Erasure scrubs those columns and deletes the salt
 *   (crypto-shredding: the digest can no longer confirm a guess), and records
 *   the erased rows in an `audit` / `anonymised` row, so the link stays
 *   verifiable and the erasure is itself evidence in the chain;
 * - `content_hash` = tagged SHA-256 of `previous_hash`, the columns that never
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
    /** A row still inside a long transaction gets this long to commit before it is linked. */
    public const int SEAL_DELAY_MINUTES = 5;

    /** audit:seal runs hourly: an unsealed row older than this was missed. */
    public const int UNSEALED_WARNING_MINUTES = 60 + self::SEAL_DELAY_MINUTES;

    public const string ERASURE_LOG_NAME = 'audit';

    public const string ERASURE_EVENT = 'anonymised';

    public const string ERASED_IDS_PROPERTY = 'anonymised_public_ids';

    /** Erased rows listed per erasure record, so one record stays a small JSON document. */
    private const int ERASED_IDS_PER_RECORD = 1000;

    private const int CHUNK_SIZE = 500;

    /**
     * Columns that never change after the write and identify no person.
     *
     * @return list<string>
     */
    private static function contentColumns(): array
    {
        return ['public_id', 'log_name', 'event', 'subject_type', 'causer_type', 'organisation_id', 'schema_version', 'chain_key', 'batch_uuid', 'created_at', 'personal_digest'];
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
            'attribute_changes', 'properties', 'request_id', 'trace_id',
        ];
    }

    /**
     * Links every unsealed row older than SEAL_DELAY_MINUTES to its chain.
     * Rows are read unlocked, then locked by primary key after the chain
     * head, and each update requires `content_hash IS NULL`: a concurrent
     * seal makes this run stop on that chain, never fork it.
     *
     * @return int the rows sealed
     */
    public function seal(): int
    {
        $activityModel = Activity::newConfiguredModel();
        $connection = $activityModel->getConnection();
        $table = $activityModel->getTable();
        $cutoff = Carbon::now('UTC')->subMinutes(self::SEAL_DELAY_MINUTES);
        $sealedRows = 0;

        $chainKeys = $connection->table($table)->useWritePdo()
            ->whereNull('content_hash')->where('created_at', '<=', $activityModel->fromDateTime($cutoff))
            ->distinct()->pluck('chain_key')->all();

        foreach ($chainKeys as $chainKey) {
            do {
                $sealedInChunk = $connection->transaction(
                    fn (): int => $this->sealChunk($connection, $table, is_string($chainKey) ? $chainKey : null, $cutoff),
                );
                $sealedRows += $sealedInChunk;
            } while ($sealedInChunk === self::CHUNK_SIZE);
        }

        return $sealedRows;
    }

    private function sealChunk(ConnectionInterface $connection, string $table, ?string $chainKey, Carbon $cutoff): int
    {
        $head = self::chain($connection->table($table), $chainKey)
            ->whereNotNull('content_hash')->orderByDesc('id')->lockForUpdate()->first(['id', 'content_hash']);
        $candidates = self::chain($connection->table($table)->useWritePdo(), $chainKey)
            ->whereNull('content_hash')->when($head, fn (Builder $query, stdClass $head) => $query->where('id', '>', $head->id))
            ->orderBy('id')->limit(self::CHUNK_SIZE)->get(['id', 'created_at'])->all();
        $ids = [];

        // Stop at the first row still inside the delay: a later id is never
        // linked before an earlier one.
        foreach ($candidates as $candidate) {
            if (self::utc($candidate->created_at)->isAfter($cutoff)) {
                break;
            }

            $ids[] = self::text($candidate->id);
        }

        $rows = $connection->table($table)->whereIn('id', $ids)->whereNull('content_hash')
            ->orderBy('id')->lockForUpdate()->get()->all();

        // Another seal got there first: this chain waits for the next run.
        if (count($rows) !== count($ids)) {
            return 0;
        }

        $previousHash = $head === null ? null : self::text($head->content_hash);

        foreach ($rows as $row) {
            $row->personal_salt = bin2hex(random_bytes(16));
            $row->personal_digest = ActivityHashFormatEnum::Sha256V1->hash(self::personalPayload($row));
            $row->previous_hash = $previousHash;
            $row->content_hash = ActivityHashFormatEnum::Sha256V1->hash(self::contentPayload($row));

            $connection->table($table)->where('id', $row->id)->whereNull('content_hash')->update([
                'personal_salt' => $row->personal_salt,
                'personal_digest' => $row->personal_digest,
                'previous_hash' => $row->previous_hash,
                'content_hash' => $row->content_hash,
            ]);

            $previousHash = $row->content_hash;
        }

        return count($rows);
    }

    /**
     * Walks every chain end to end. Per chain it reports the first break: a
     * changed row, a personal digest that no longer matches, a salt deleted
     * without a recorded erasure, or a broken link. A link may skip rows only
     * where the retention prune could have deleted them, that is when the
     * row before the gap is past the shortest retention floor. Unsealed rows
     * older than UNSEALED_WARNING_MINUTES are warnings: audit:seal missed them.
     *
     * @return array{verified: int, gaps: int, breaks: array<string, string>, warnings: list<string>}
     */
    public function verify(ConfigRepository $config): array
    {
        $activityModel = Activity::newConfiguredModel();
        $connection = $activityModel->getConnection();
        $table = $activityModel->getTable();
        $now = Carbon::now('UTC');
        $pruneFloor = $now->copy()->subDays(RetentionPurgeService::fromConfig($config)->retentionDays);
        $erasedPublicIds = $this->erasedPublicIds($connection, $table);
        $report = ['verified' => 0, 'gaps' => 0, 'breaks' => [], 'warnings' => []];

        $chainKeys = $connection->table($table)->distinct()->pluck('chain_key')->all();

        foreach ($chainKeys as $chainKey) {
            $chainKey = is_string($chainKey) ? $chainKey : null;
            $chainName = $chainKey ?? 'instance';
            $previous = null;

            foreach (self::chain($connection->table($table), $chainKey)->whereNotNull('content_hash')->lazyById(self::CHUNK_SIZE) as $row) {
                $hasUnsealedRowsBefore = fn (stdClass $previous): bool => self::chain($connection->table($table), $chainKey)
                    ->whereNull('content_hash')->where('id', '>', $previous->id)->where('id', '<', $row->id)->exists();
                $break = self::rowBreak($row, $previous, $pruneFloor, $erasedPublicIds, $hasUnsealedRowsBefore, $report['gaps']);

                if ($break !== null) {
                    $report['breaks'][$chainName] = 'row '.self::text($row->public_id).': '.$break;

                    break;
                }

                $report['verified']++;
                $previous = $row;
            }

            $unsealedRows = self::chain($connection->table($table), $chainKey)->whereNull('content_hash')
                ->where('created_at', '<', $activityModel->fromDateTime($now->copy()->subMinutes(self::UNSEALED_WARNING_MINUTES)))
                ->count();

            if ($unsealedRows > 0) {
                $report['warnings'][] = "chain {$chainName}: {$unsealedRows} unsealed rows older than ".self::UNSEALED_WARNING_MINUTES.' minutes';
            }
        }

        return $report;
    }

    /**
     * @param  array<string, string>  $erasedPublicIds
     * @param  callable(stdClass): bool  $hasUnsealedRowsBefore  whether an unsealed row sits between $previous and $row
     */
    private static function rowBreak(stdClass $row, ?stdClass $previous, Carbon $pruneFloor, array $erasedPublicIds, callable $hasUnsealedRowsBefore, int &$gaps): ?string
    {
        if ($previous === null) {
            // The first surviving row: the rows before it were pruned.
            $gaps += $row->previous_hash === null ? 0 : 1;
        } elseif ($row->previous_hash !== $previous->content_hash) {
            // The prune deletes whole rows; a row left without its hash
            // inside the gap was unlinked by somebody else.
            if (! self::utc($previous->created_at)->isBefore($pruneFloor) || $hasUnsealedRowsBefore($previous)) {
                return 'previous_hash does not link to row '.self::text($previous->public_id);
            }

            $gaps++;
        }

        if (! ActivityHashFormatEnum::verify(self::text($row->content_hash), self::contentPayload($row))) {
            return 'content_hash does not match the row';
        }

        if ($row->personal_salt === null) {
            return isset($erasedPublicIds[self::text($row->public_id)]) ? null : 'personal_salt was removed without a recorded erasure';
        }

        return ActivityHashFormatEnum::verify(self::text($row->personal_digest), self::personalPayload($row))
            ? null
            : 'personal data changed after the row was sealed';
    }

    /**
     * Writes the erasure record: the public ids of the rows just scrubbed,
     * whose personal salt was deleted, so audit:verify accepts their digests
     * as released and the erasure itself is in the chain. It holds no
     * personal data and is held as long as the security floor, so it
     * outlives the rows it lists.
     *
     * @param  list<string>  $anonymisedPublicIds
     */
    public static function recordErasure(ConnectionInterface $connection, string $table, ConfigRepository $config, array $anonymisedPublicIds): void
    {
        $activityModel = Activity::newConfiguredModel();
        $now = Carbon::now('UTC');
        $retainUntil = $now->copy()->addDays(RetentionPurgeService::fromConfig($config)->securityRetentionDays);

        foreach (array_chunk($anonymisedPublicIds, self::ERASED_IDS_PER_RECORD) as $publicIds) {
            $connection->table($table)->insert([
                'public_id' => Str::uuid7()->toString(),
                'log_name' => self::ERASURE_LOG_NAME,
                'event' => self::ERASURE_EVENT,
                'description' => 'Activity rows anonymised',
                'properties' => json_encode([self::ERASED_IDS_PROPERTY => $publicIds], JSON_THROW_ON_ERROR),
                'schema_version' => Activity::currentSchemaVersion(),
                'retain_until' => $activityModel->fromDateTime($retainUntil),
                'created_at' => $activityModel->fromDateTime($now),
                'updated_at' => $activityModel->fromDateTime($now),
            ]);
        }
    }

    /**
     * shortcut: loads every erased public id into memory; fine for erasure
     * volumes, move to a per-row lookup if a product erases millions of rows.
     *
     * @return array<string, string>
     */
    private function erasedPublicIds(ConnectionInterface $connection, string $table): array
    {
        $erasedPublicIds = [];
        $records = $connection->table($table)->where('log_name', self::ERASURE_LOG_NAME)->where('event', self::ERASURE_EVENT)
            ->whereNull('causer_type')->pluck('properties');

        foreach ($records as $properties) {
            $decoded = is_string($properties) ? json_decode($properties, true) : null;
            $publicIds = is_array($decoded) ? ($decoded[self::ERASED_IDS_PROPERTY] ?? []) : [];

            foreach (is_array($publicIds) ? $publicIds : [] as $publicId) {
                if (is_string($publicId)) {
                    $erasedPublicIds[$publicId] = $publicId;
                }
            }
        }

        return $erasedPublicIds;
    }

    private static function chain(Builder $query, ?string $chainKey): Builder
    {
        return $chainKey === null ? $query->whereNull('chain_key') : $query->where('chain_key', $chainKey);
    }

    private static function contentPayload(stdClass $row): string
    {
        return ($row->previous_hash === null ? '' : self::text($row->previous_hash))."\n".self::payload($row, self::contentColumns());
    }

    private static function personalPayload(stdClass $row): string
    {
        return self::text($row->personal_salt)."\n".self::payload($row, self::personalColumns());
    }

    /**
     * `name=N` for null, `name=S<bytes>:<value>` otherwise, one per line in a
     * fixed order. Dates are normalised to UTC seconds and numbers to their
     * decimal text, so every engine yields the same payload.
     *
     * @param  list<string>  $columns
     */
    private static function payload(stdClass $row, array $columns): string
    {
        $lines = [];

        foreach ($columns as $column) {
            $value = $row->{$column} ?? null;

            if ($value !== null) {
                $value = $column === 'created_at' ? self::utc($value)->format('Y-m-d H:i:s') : self::text($value);
            }

            $lines[] = $column.'='.($value === null ? 'N' : 'S'.strlen($value).':'.$value);
        }

        return implode("\n", $lines);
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
