<?php

declare(strict_types=1);

namespace Qiick\Audit\Concerns;

use Illuminate\Database\Eloquent\Relations\MorphMany;
use Qiick\Audit\Models\Activity;

/**
 * The package's LogsActivityTrait (with the secret floor) and
 * CausesActivityTrait in one trait, in place of Spatie's HasActivity, which
 * would bring Spatie's LogsActivity without the floor.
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
