<?php

declare(strict_types=1);

namespace Qiick\Audit\Tests\Support;

/**
 * Moves the purge's monotonic clock without sleeping. The mutation run repeats
 * these tests hundreds of times, so real waits would exceed its time limit.
 */
final class PurgeClock
{
    private const int NANOSECONDS_PER_SECOND = 1_000_000_000;

    public static int $elapsedNanoseconds = 0;

    public static function advance(int $seconds): void
    {
        self::$elapsedNanoseconds += $seconds * self::NANOSECONDS_PER_SECOND;
    }
}
