<?php

declare(strict_types=1);

namespace Qiick\Audit\Tests\Feature;

use Illuminate\Console\Scheduling\Event as ScheduledEvent;
use Illuminate\Console\Scheduling\Schedule;
use PHPUnit\Framework\Attributes\DataProvider;
use Qiick\Audit\Tests\Support\PackageTestCase;

/**
 * The purge schedule follows audit.prune.time, and a product that runs the
 * purge itself turns the package schedule off with audit.prune.schedule.
 */
final class PurgeScheduleConfigTest extends PackageTestCase
{
    private mixed $publishedPurgeTime = '04:15';

    private bool $shouldSchedulePurge = true;

    public function test_it_schedules_at_the_configured_time(): void
    {
        $this->assertSame(['15 4 * * *'], $this->purgeExpressions());
    }

    public function test_it_does_not_schedule_when_the_product_turns_it_off(): void
    {
        config()->set('audit.prune.schedule', false);
        $this->app->forgetInstance(Schedule::class);

        $this->assertSame([], $this->purgeExpressions());
    }

    #[DataProvider('invalidPurgeTimes')]
    public function test_it_refuses_a_purge_time_that_is_not_hh_mm(mixed $purgeTime): void
    {
        config()->set('audit.prune.time', $purgeTime);
        $this->app->forgetInstance(Schedule::class);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('audit.prune.time must be a time of day as HH:MM.');

        $this->app->make(Schedule::class);
    }

    #[DataProvider('purgeScheduleModes')]
    public function test_an_invalid_purge_time_stops_application_boot(bool $shouldSchedulePurge): void
    {
        $this->publishedPurgeTime = '99:99';
        $this->shouldSchedulePurge = $shouldSchedulePurge;

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('audit.prune.time must be a time of day as HH:MM.');

        $this->refreshApplication();
    }

    /** @return array<string, array{bool}> */
    public static function purgeScheduleModes(): array
    {
        return ['package schedule' => [true], 'product schedule' => [false]];
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function invalidPurgeTimes(): array
    {
        return [
            'empty' => [''],
            'null' => [null],
            'hour only' => ['3'],
            'hour 24' => ['24:00'],
            'minute 60' => ['03:60'],
            'seconds' => ['03:00:00'],
            'trailing text' => ['03:00 '],
            'leading text' => ['x03:00'],
        ];
    }

    public function test_it_accepts_the_edges_of_the_day(): void
    {
        foreach (['00:00' => '0 0 * * *', '23:59' => '59 23 * * *', '19:30' => '30 19 * * *'] as $purgeTime => $expression) {
            config()->set('audit.prune.time', $purgeTime);
            $this->app->forgetInstance(Schedule::class);

            $this->assertSame([$expression], $this->purgeExpressions());
        }
    }

    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);
        $app['config']->set('audit.prune.time', $this->publishedPurgeTime);
        $app['config']->set('audit.prune.schedule', $this->shouldSchedulePurge);
        $app['config']->set('audit.retention_days', 30);
    }

    public function test_it_feeds_audit_retention_days_to_spatie(): void
    {
        $this->assertSame(30, config('activitylog.clean_after_days'));
    }

    /**
     * @return list<string>
     */
    private function purgeExpressions(): array
    {
        return collect($this->app->make(Schedule::class)->events())
            ->filter(fn (ScheduledEvent $event): bool => str_contains((string) $event->command, 'audit:prune'))
            ->map(fn (ScheduledEvent $event): string => $event->expression)
            ->values()
            ->all();
    }
}
