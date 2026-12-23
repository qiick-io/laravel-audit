<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Qiick\Audit\Tests\Support\PurgeClock;

/** PHP calls this one from the purge services, because they do not qualify hrtime(). */
function hrtime(bool $asNumber): int|float
{
    return \hrtime($asNumber) + PurgeClock::$elapsedNanoseconds;
}
