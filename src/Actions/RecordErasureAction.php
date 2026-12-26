<?php

declare(strict_types=1);

namespace Qiick\Audit\Actions;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use Illuminate\Support\Str;
use InvalidArgumentException;
use LogicException;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\ActivityChainService;

/**
 * Finishes an erasure a product did itself: without its salt the sealed digest
 * cannot confirm a guess about the erased values, and with the proof
 * audit:verify can tell the change from tampering.
 *
 * @internal
 */
final readonly class RecordErasureAction
{
    public function __construct(private ConfigRepository $config) {}

    /**
     * @param  list<string>  $publicIds
     *
     * @throws LogicException rolling the caller's transaction back
     */
    public function execute(array $publicIds): void
    {
        $activity = Activity::newConfiguredModel();
        $connection = $activity->getConnection();

        if ($connection->transactionLevel() === 0) {
            throw new LogicException('Record an erasure in the transaction that changes the entries: neither may be committed alone.');
        }

        // PostgreSQL would answer with an exception that holds the value, and abort the caller's transaction.
        if (array_filter($publicIds, fn (mixed $publicId): bool => ! Str::isUuid($publicId)) !== []) {
            throw new InvalidArgumentException('An erasure is recorded for the public UUIDs of the entries.');
        }

        $publicIds = array_unique(array_map(strtolower(...), $publicIds));
        $now = $activity->fromDateTime(Carbon::now('UTC'));

        foreach (array_chunk($publicIds, ActivityChainService::ERASED_ROWS_PER_RECORD) as $chunk) {
            $ids = $connection->table($activity->getTable())->whereIn('public_id', $chunk)
                ->where('is_erasure_record', false)
                ->where(fn (Builder $holds) => $holds->whereNull('retain_until')->orWhere('retain_until', '<=', $now))
                ->orderBy('id')->lockForUpdate()->pluck('id')->all();

            if (count($ids) !== count($chunk)) {
                throw new LogicException('An erasure can only be recorded for existing entries that are neither under a legal hold nor proofs of an erasure.');
            }

            $connection->table($activity->getTable())->whereIn('id', $ids)->update(['anonymised_at' => $now, 'personal_salt' => null]);
            ActivityChainService::recordErasure($connection, $activity->getTable(), $this->config, $chunk);
        }
    }
}
