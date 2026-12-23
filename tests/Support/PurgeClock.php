<?php

declare(strict_types=1);

namespace Qiick\Audit\Tests\Support;

use RuntimeException;

/**
 * Moves the purge's monotonic clock without sleeping. The mutation run repeats
 * these tests hundreds of times, so real waits would exceed its time limit.
 * The purge reads the clock before each statement on the activity table, so the
 * read limit fails a mutant that loops forever long before the process timeout.
 */
final class PurgeClock
{
    private const int NANOSECONDS_PER_SECOND = 1_000_000_000;

    /** Three times what the longest test needs. */
    private const int MAXIMUM_READS_PER_TEST = 5_000;

    public static int $elapsedNanoseconds = 0;

    public static int $reads = 0;

    public static function reset(): void
    {
        self::$elapsedNanoseconds = 0;
        self::$reads = 0;
    }

    public static function read(): int
    {
        if (++self::$reads > self::MAXIMUM_READS_PER_TEST) {
            throw new RuntimeException('The purge ran far more statements than any test needs.');
        }

        return (int) hrtime(true) + self::$elapsedNanoseconds;
    }

    public static function advance(int $seconds): void
    {
        self::$elapsedNanoseconds += $seconds * self::NANOSECONDS_PER_SECOND;
    }
}
