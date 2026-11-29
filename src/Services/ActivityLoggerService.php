<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use LogicException;
use Qiick\Audit\Models\Activity;
use Spatie\Activitylog\Support\ActivityLogger as SpatieActivityLogger;

/**
 * Spatie's logger, bound in its place by the package provider.
 *
 * Spatie decides whether a causer is already set by reading a hard-coded
 * `causer_id` attribute. When `audit.columns` renames that column (a product
 * adopting the package on an older table), the read would always see null
 * and replace an already chosen causer with the default one; this logger
 * reads the configured column instead.
 *
 * @internal
 */
class ActivityLoggerService extends SpatieActivityLogger
{
    protected function useDefaultCauserIfNoneWasGiven(): void
    {
        $activity = $this->getActivity();

        if ($this->causerWasSet) {
            return;
        }

        if (! $activity instanceof Activity) {
            throw new LogicException('The activity logger needs an activity model that extends '.Activity::class.'.');
        }

        if ($activity->getAttribute(Activity::idColumn('causer_id')) !== null) {
            return;
        }

        $activity->causer()->associate($this->causerResolver->resolve());
    }
}
