<?php

declare(strict_types=1);

namespace Qiick\Audit\Laravel;

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Container\Container;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Routing\Events\RouteMatched;
use Illuminate\Support\ServiceProvider;
use InvalidArgumentException;
use LogicException;
use Qiick\Audit\Actions\CleanActivityLogAction;
use Qiick\Audit\Actions\LogActivityAction;
use Qiick\Audit\Anonymisation\ActivityAnonymiser;
use Qiick\Audit\AuditContext;
use Qiick\Audit\Console\Commands\CheckAuditCommand;
use Qiick\Audit\Console\Commands\PurgeActivityLogCommand;
use Qiick\Audit\Contracts\AuditActorResolver;
use Qiick\Audit\Contracts\AuditActorResolverContract;
use Qiick\Audit\Contracts\AuditAnonymiser;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Contracts\OrganisationResolver;
use Qiick\Audit\Contracts\OrganisationResolverContract;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Resolvers\NullOrganisationResolver;
use Qiick\Audit\Resolvers\RequestAttributeActorResolver;
use Qiick\Audit\Services\ActivityLoggerService;
use Spatie\Activitylog\Actions\CleanActivityLogAction as SpatieCleanActivityLogAction;
use Spatie\Activitylog\Actions\LogActivityAction as SpatieLogActivityAction;
use Spatie\Activitylog\Models\Activity as SpatieActivity;
use Spatie\Activitylog\Support\ActivityLogger as SpatieActivityLogger;

use function Qiick\Audit\registerDeprecatedAliases;

/**
 * Registers the package in a Laravel app. Auto-discovered through
 * `extra.laravel.providers` in composer.json.
 *
 * Merges the `audit` config, makes the package Activity model Spatie's
 * activity model, publishes it under the `audit-config` tag and loads the
 * activity_log migration unless `audit.migrations.load` is false.
 *
 * @api
 */
final class AuditServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        // Before anything type-checks a 0.x name (aliases.php explains why).
        registerDeprecatedAliases();
        $this->registerConfiguration();
        $this->registerBindings();
    }

    public function boot(): void
    {
        $this->mergeNestedConfigDefaults();
        $this->usePackageActivityModel();
        $this->usePackageActions();

        (new AuditBootChecks($this->app->make('config'), $this->app->isProduction()))->assert();

        $this->scheduleRetentionPurge();
        $this->replaceSpatieActivityLogger();
        $this->rememberHttpRequestOnRouteMatched();
        $this->publishConfiguration();
        $this->loadPackageMigrations();
    }

    private function registerConfiguration(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../../config/audit.php', 'audit');
    }

    private function registerBindings(): void
    {
        $this->app->scoped(AuditContext::class);

        // bindIf: a product provider that bound its own resolver keeps it. The
        // package resolves the suffixed contracts, which fall back to the 0.x
        // binding, so a product binding under either name is the one used.
        $this->app->bindIf(AuditActorResolver::class, RequestAttributeActorResolver::class);
        $this->app->bindIf(AuditActorResolverContract::class, fn (Container $app) => $app->make(AuditActorResolver::class));
        $this->app->bindIf(OrganisationResolver::class, NullOrganisationResolver::class);
        $this->app->bindIf(OrganisationResolverContract::class, fn (Container $app) => $app->make(OrganisationResolver::class));
        $this->app->bindIf(AuditAnonymiser::class, ActivityAnonymiser::class);
        $this->app->bindIf(AuditAnonymiserContract::class, fn (Container $app) => $app->make(AuditAnonymiser::class));

        // The eraser takes the canonical contract, so a product anonymiser
        // bound under either name is the one fleet erasure runs.
        $this->app->bindIf(AuditEraser::class, fn (Container $app) => new AuditEraser($app->make(AuditAnonymiserContract::class)));
    }

    /**
     * Laravel merges only the top level of published config, so a config file
     * published before a nested key existed would lose that key. A missing
     * `purge.schedule` or `migrations.load` would silently turn the purge or
     * the table off, so every nested switch gets its package default.
     *
     * @throws InvalidArgumentException when a nested block is not an array, or
     *                                  a switch of it is not a boolean.
     */
    private function mergeNestedConfigDefaults(): void
    {
        $config = $this->app->make('config');
        $packageDefaults = require __DIR__.'/../../config/audit.php';

        foreach (['purge', 'migrations', 'columns'] as $block) {
            $configuredBlock = $config->get("audit.{$block}");

            if (! is_array($configuredBlock)) {
                throw new InvalidArgumentException("audit.{$block} must be an array.");
            }

            $defaultBlock = is_array($packageDefaults) ? $packageDefaults[$block] : null;

            if (! is_array($defaultBlock)) {
                throw new LogicException("The package config has no audit.{$block} block.");
            }

            $config->set("audit.{$block}", array_merge($defaultBlock, $configuredBlock));
        }

        // A string 'true' would leave the purge unscheduled or the table
        // missing without a word: the switches take booleans only.
        foreach (['audit.purge.schedule', 'audit.migrations.load'] as $switch) {
            if (! is_bool($config->get($switch))) {
                throw new InvalidArgumentException("{$switch} must be true or false.");
            }
        }
    }

    /** Point Spatie at the package Activity model unless the product chose a subclass. */
    private function usePackageActivityModel(): void
    {
        $config = $this->app->make('config');
        $configuredModel = $config->get('activitylog.activity_model');

        if ($configuredModel === null || $configuredModel === SpatieActivity::class) {
            $config->set('activitylog.activity_model', Activity::class);
        }
    }

    /** Route Spatie's log and clean actions through the package's versions. */
    private function usePackageActions(): void
    {
        $config = $this->app->make('config');
        $configuredAction = $config->get('activitylog.actions.log_activity');

        if ($configuredAction === null || $configuredAction === SpatieLogActivityAction::class) {
            $config->set('activitylog.actions.log_activity', LogActivityAction::class);
        }

        $configuredCleanAction = $config->get('activitylog.actions.clean_log');

        if ($configuredCleanAction === null || $configuredCleanAction === SpatieCleanActivityLogAction::class) {
            $config->set('activitylog.actions.clean_log', CleanActivityLogAction::class);
        }
    }

    /**
     * Retention is a privacy obligation (design §10), so the purge does not
     * depend on a product remembering to schedule it: it runs daily unless
     * the product turns `audit.purge.schedule` off and runs it itself.
     */
    private function scheduleRetentionPurge(): void
    {
        $config = $this->app->make('config');
        $config->set('activitylog.clean_after_days', $config->get('audit.retention_days'));

        $this->commands([PurgeActivityLogCommand::class, CheckAuditCommand::class]);

        $this->callAfterResolving(Schedule::class, function (Schedule $schedule) use ($config): void {
            if ($config->get('audit.purge.schedule') !== true) {
                return;
            }

            $purgeTime = $config->get('audit.purge.time');

            if (! is_string($purgeTime) || preg_match('/\A([01]\d|2[0-3]):[0-5]\d\z/', $purgeTime) !== 1) {
                throw new InvalidArgumentException('audit.purge.time must be a time of day as HH:MM.');
            }

            // One run at a time across servers (needs a cache store with locks,
            // shared by the servers, as Laravel's scheduler always does).
            $schedule->command(PurgeActivityLogCommand::class)
                ->dailyAt($purgeTime)
                ->timezone('UTC')
                ->withoutOverlapping()
                ->onOneServer();
        });
    }

    /** Spatie binds its logger in register(); binding at boot replaces it in any provider order. */
    private function replaceSpatieActivityLogger(): void
    {
        $this->app->bind(SpatieActivityLogger::class, ActivityLoggerService::class);
    }

    private function rememberHttpRequestOnRouteMatched(): void
    {
        $this->app->make(Dispatcher::class)->listen(
            RouteMatched::class,
            fn (RouteMatched $routeMatched) => AuditContext::rememberHttpRequest($routeMatched->request),
        );
    }

    private function publishConfiguration(): void
    {
        $this->publishes([
            __DIR__.'/../../config/audit.php' => $this->app->configPath('audit.php'),
        ], 'audit-config');
    }

    private function loadPackageMigrations(): void
    {
        if ($this->app->make('config')->get('audit.migrations.load') === true) {
            $this->loadMigrationsFrom(__DIR__.'/../../database/migrations');
        }
    }
}
