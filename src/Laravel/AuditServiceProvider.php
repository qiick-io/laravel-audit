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
use Qiick\Audit\Console\Commands\CleanActivityLogCommand;
use Qiick\Audit\Console\Commands\PruneActivityLogCommand;
use Qiick\Audit\Console\Commands\SealActivityChainCommand;
use Qiick\Audit\Console\Commands\VerifyActivityChainCommand;
use Qiick\Audit\Contracts\AuditActorResolverContract;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Contracts\OrganisationResolverContract;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Export\AuditExporter;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Resolvers\NullOrganisationResolver;
use Qiick\Audit\Resolvers\RequestAttributeActorResolver;
use Qiick\Audit\Services\ActivityBufferService;
use Qiick\Audit\Services\ActivityLoggerService;
use Qiick\Audit\Services\AuditConfigService;
use Qiick\Audit\Services\SettingsChangeLogService;
use Spatie\Activitylog\Actions\CleanActivityLogAction as SpatieCleanActivityLogAction;
use Spatie\Activitylog\Actions\LogActivityAction as SpatieLogActivityAction;
use Spatie\Activitylog\Commands\CleanActivitylogCommand as SpatieCleanActivityLogCommand;
use Spatie\Activitylog\Models\Activity as SpatieActivity;
use Spatie\Activitylog\Support\ActivityBuffer;
use Spatie\Activitylog\Support\ActivityLogger as SpatieActivityLogger;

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
    /** laravel-settings' history hook, implemented by SettingsChangeLogService when that package is installed. */
    private const string SETTINGS_RECORDER_CONTRACT = 'Qiick\\Settings\\Contracts\\SettingsChangeRecorderContract';

    public function register(): void
    {
        $this->registerConfiguration();
        $this->registerBindings();
    }

    public function boot(): void
    {
        $this->mergeConfigDefaults();
        $this->usePackageActivityModel();
        $this->usePackageActions();

        (new AuditBootChecks($this->app->make('config'), $this->app->isProduction()))->assert();

        $this->scheduleRetentionPurge();
        // Spatie registers these bindings before either provider boots.
        $this->app->bind(SpatieActivityLogger::class, ActivityLoggerService::class);
        $this->app->scoped(ActivityBuffer::class, ActivityBufferService::class);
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

        // bindIf: a product provider that bound its own implementation keeps it.
        $this->app->bindIf(AuditActorResolverContract::class, RequestAttributeActorResolver::class);
        $this->app->bindIf(OrganisationResolverContract::class, NullOrganisationResolver::class);
        $this->app->bindIf(AuditAnonymiserContract::class, ActivityAnonymiser::class);
        $this->app->bindIf(AuditEraser::class, fn (Container $app) => new AuditEraser($app->make(AuditAnonymiserContract::class)));
        $this->app->bindIf(AuditExporter::class);

        // laravel-settings binds a no-op with bindIf; bind wins in either provider order. The
        // contract is checked by name: loading SettingsChangeLogService without it would be fatal.
        if (interface_exists(self::SETTINGS_RECORDER_CONTRACT)) {
            $this->app->bind(self::SETTINGS_RECORDER_CONTRACT, SettingsChangeLogService::class);
        }
    }

    /**
     * Apply defaults to older published config before boot checks read it.
     * Laravel merges only the top level during registration and skips that
     * merge with cached config. A missing nested switch could silently stop
     * the prune or skip loading the table.
     *
     * @throws InvalidArgumentException when a nested block is not an array, or
     *                                  a switch of it is not a boolean.
     */
    private function mergeConfigDefaults(): void
    {
        $config = $this->app->make('config');
        $packageDefaults = require __DIR__.'/../../config/audit.php';

        if (! is_array($packageDefaults)) {
            throw new LogicException('The package audit config must be an array.');
        }

        $configuredAudit = $config->get('audit', []);

        if (! is_array($configuredAudit)) {
            throw new InvalidArgumentException('audit must be an array.');
        }

        $config->set('audit', array_replace($packageDefaults, $configuredAudit));

        foreach (['chain', 'prune', 'migrations', 'columns'] as $block) {
            $configuredBlock = $config->get("audit.{$block}");

            if (! is_array($configuredBlock)) {
                throw new InvalidArgumentException("audit.{$block} must be an array.");
            }

            $defaultBlock = $packageDefaults[$block] ?? null;

            if (! is_array($defaultBlock)) {
                throw new LogicException("The package config has no audit.{$block} block.");
            }

            $config->set("audit.{$block}", array_merge($defaultBlock, $configuredBlock));
        }

        // A string 'true' would leave the purge unscheduled or the table
        // missing without a word: the switches take booleans only.
        foreach (['audit.chain.schedule', 'audit.prune.schedule', 'audit.migrations.load'] as $switch) {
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
     * Retention is a privacy obligation, so the purge does not
     * depend on a product remembering to schedule it: it runs daily unless
     * the product turns `audit.prune.schedule` off and runs it itself.
     */
    private function scheduleRetentionPurge(): void
    {
        $config = $this->app->make('config');
        $config->set('activitylog.clean_after_days', $config->get('audit.retention_days'));

        $this->app->bind(SpatieCleanActivityLogCommand::class, CleanActivityLogCommand::class);
        $this->commands([PruneActivityLogCommand::class, CheckAuditCommand::class, SealActivityChainCommand::class, VerifyActivityChainCommand::class]);

        $this->callAfterResolving(Schedule::class, function (Schedule $schedule) use ($config): void {
            if ($config->get('audit.chain.schedule') === true) {
                $schedule->command(SealActivityChainCommand::class)->hourly()->withoutOverlapping()->onOneServer();
            }

            if ($config->get('audit.prune.schedule') !== true) {
                return;
            }

            // One run at a time across servers (needs a cache store with locks,
            // shared by the servers, as Laravel's scheduler always does).
            $schedule->command(PruneActivityLogCommand::class)
                ->dailyAt(AuditConfigService::pruneTime($config))
                ->timezone('UTC')
                ->withoutOverlapping()
                ->onOneServer();
        });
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
