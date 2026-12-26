<?php

declare(strict_types=1);

namespace Qiick\Audit\Actions;

use Generator;
use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use JsonException;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\ActivityChainService;
use Qiick\Audit\Services\ActivityPageService;
use stdClass;

/**
 * Data minimisation for entries the newest-entries rule keeps past their
 * maximum age: the entry stays, what identifies the visitor goes. Each change
 * is recorded as an erasure in the audit chain, so audit:verify accepts it.
 *
 * @internal
 */
final readonly class ClearExpiredContextAction
{
    /** @param list<string> $contextKeys */
    public function __construct(private ConfigRepository $config, private array $contextKeys) {}

    /**
     * @param  list<int|string>  $ids
     * @return int the number of entries changed
     */
    public function execute(Builder $expired, array $ids): int
    {
        $activity = Activity::newConfiguredModel();
        $connection = $activity->getConnection();

        return $connection->transaction(function () use ($activity, $connection, $expired, $ids): int {
            // Selected again under the lock: a legal hold can have started since.
            $entries = $this->entriesWithContext((clone $expired)->lockForUpdate(), $ids);
            $clearedPublicIds = [];

            foreach ($entries as $entry) {
                $connection->table($activity->getTable())->where('id', $entry->id)->update([
                    'properties' => $this->withoutContext($entry),
                    'anonymised_at' => $activity->fromDateTime(Carbon::now('UTC')),
                    // Without its salt the sealed digest cannot confirm a guess about the cleared values.
                    'personal_salt' => null,
                ]);
                /** @var string $publicId public_id is a non-null uuid column */
                $publicId = $entry->public_id;
                $clearedPublicIds[] = $publicId;
            }

            ActivityChainService::recordErasure($connection, $activity->getTable(), $this->config, $clearedPublicIds);

            return count($clearedPublicIds);
        });
    }

    /**
     * The entries that hold a configured key at their top level, in id order
     * and in pages bounded by size.
     *
     * @param  list<int|string>  $ids
     * @return Generator<int, stdClass>
     */
    public function entriesWithContext(Builder $expired, array $ids): Generator
    {
        $entries = (clone $expired)->whereIn('id', $ids)->select(['id', 'public_id', 'properties']);

        foreach (ActivityPageService::rows($entries, ['properties'], hasJsonFilter: true) as $entry) {
            if ($this->withoutContext($entry) !== $entry->properties) {
                yield $entry;
            }
        }
    }

    /**
     * The stored text itself when no configured key is at its top level, or
     * when PHP cannot read it: clearing it as a whole would destroy evidence.
     */
    private function withoutContext(stdClass $entry): string
    {
        /** @var string $stored the candidate query matches only text */
        $stored = $entry->properties;

        try {
            $properties = json_decode($stored, flags: JSON_THROW_ON_ERROR);

            if (! $properties instanceof stdClass || array_intersect_key(array_flip($this->contextKeys), get_object_vars($properties)) === []) {
                return $stored;
            }

            foreach ($this->contextKeys as $contextKey) {
                unset($properties->{$contextKey});
            }

            return json_encode($properties, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return $stored;
        }
    }
}
