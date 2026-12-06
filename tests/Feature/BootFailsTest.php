<?php

declare(strict_types=1);

namespace Qiick\Audit\Tests\Feature;

use Qiick\Audit\Tests\Support\PackageTestCase;

/**
 * A product may use its local time zone while the audit package writes UTC.
 */
final class BootFailsTest extends PackageTestCase
{
    public function test_the_application_boots_with_a_non_utc_timezone(): void
    {
        self::assertSame('Europe/Rome', config('app.timezone'));
    }

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('app.timezone', 'Europe/Rome');
    }
}
