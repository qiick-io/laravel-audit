<?php

declare(strict_types=1);

namespace Qiick\Audit\Concerns;

use Illuminate\Database\Eloquent\Relations\MorphMany;
use Qiick\Audit\Models\Activity;

/**
 * The suffixed name of the combined trait. The original HasActivity name stays
 * available for 0.x models; both names expose the same relations.
 *
 * @api
 */
trait HasActivityTrait
{
    use CausesActivityTrait;
    use LogsActivityTrait;

    /**
     * @return MorphMany<Activity, $this>
     */
    public function activities(): MorphMany
    {
        return $this->activitiesAsSubject();
    }
}
