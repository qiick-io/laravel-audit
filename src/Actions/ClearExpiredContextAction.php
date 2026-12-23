<?php

declare(strict_types=1);

namespace Qiick\Audit\Actions;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Carbon;
use JsonException;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\ActivityChainService;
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
            $entries = (clone $expired)->whereIn('id', $ids)->orderBy('id')->lockForUpdate()->get(['id', 'public_id', 'properties']);
            $clearedPublicIds = [];

            foreach ($entries as $entry) {
                if (! $this->hasContext($entry)) {
                    continue;
                }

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

    public function hasContext(stdClass $entry): bool
    {
        return $this->withoutContext($entry) !== $entry->properties;
    }

    /**
     * The stored text itself when no configured key is at its top level. Null
     * when PHP cannot read it: its keys cannot be cleared one by one, and no
     * minimum age protects it any more.
     */
    private function withoutContext(stdClass $entry): ?string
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
            return null;
        }
    }
}
