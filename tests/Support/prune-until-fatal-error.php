<?php

declare(strict_types=1);

use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Foundation\Exceptions\Handler;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Orchestra\Testbench\Foundation\Application;
use Qiick\Audit\Audit;
use Qiick\Audit\Laravel\AuditServiceProvider;
use Spatie\Activitylog\ActivitylogServiceProvider;

/*
 * Runs a prune in a process of its own that reaches the memory limit at its
 * first statement. Usage: php prune-until-fatal-error.php <lock directory>
 */

require __DIR__.'/../../vendor/autoload.php';

/** Enough for Laravel, which reports the error before the purge can release its lock. */
const BYTES_LEFT = 8 * 1024 * 1024;

$app = Application::create();
// The handler of an installed application. The one for tests needs more memory than is left.
$app->singleton(ExceptionHandler::class, Handler::class);
config()->set([
    'app.key' => str_repeat('a', 32),
    'cache.default' => 'file',
    'cache.stores.file' => ['driver' => 'file', 'path' => $argv[1], 'lock_path' => $argv[1]],
    'database.default' => 'sqlite',
    'database.connections.sqlite' => ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => ''],
]);
$app->register(ActivitylogServiceProvider::class);
$app->register(AuditServiceProvider::class);
Artisan::call('migrate');

DB::connection()->beforeExecuting(function (): void {
    ini_set('memory_limit', (string) (memory_get_usage(true) + BYTES_LEFT));
    str_repeat('x', 2 * BYTES_LEFT);
});

Audit::prune();
