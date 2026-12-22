<?php

declare(strict_types=1);

use Qiick\Audit\Actions\CleanActivityLogAction;
use Qiick\Audit\Actions\LogActivityAction;
use Qiick\Audit\Laravel\AuditBootChecks;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Tests\Support\Models\ProductActivity;
use Qiick\Audit\Tests\Support\ProductCleanActivityLogAction;
use Qiick\Audit\Tests\Support\ProductLogActivityAction;
use Spatie\Activitylog\Actions\LogActivityAction as SpatieLogActivityAction;
use Spatie\Activitylog\Models\Activity as SpatieActivity;

/*
 * Boot checks (design §4): the package model and action are in use,
 * and in production the log can be neither turned off nor
 * buffered after the response (A9, OWASP: security events must not be lost
 * or turned off by one env variable).
 */

function bootChecks(string $environment = 'testing'): AuditBootChecks
{
    return new AuditBootChecks(config(), $environment === 'production');
}

it('passes with the package defaults', function (): void {
    bootChecks('production')->assert();
    bootChecks()->assert();

    expect(true)->toBeTrue();
});

it('accepts a product model and action that extend the package ones', function (): void {
    config()->set('activitylog.activity_model', ProductActivity::class);
    config()->set('activitylog.actions.log_activity', ProductLogActivityAction::class);
    config()->set('activitylog.actions.clean_log', ProductCleanActivityLogAction::class);

    bootChecks('production')->assert();

    expect(true)->toBeTrue();
});

it('fails when the activity model does not extend the package model', function (mixed $modelClass): void {
    config()->set('activitylog.activity_model', $modelClass);

    expect(fn () => bootChecks()->assert())
        ->toThrow(RuntimeException::class, 'activitylog.activity_model must extend '.Activity::class.'.');
})->with(['spatie model' => [SpatieActivity::class], 'null' => [null], 'unknown' => ['App\\Models\\Missing']]);

it('fails when the logging action does not extend the package action', function (mixed $actionClass): void {
    config()->set('activitylog.actions.log_activity', $actionClass);

    expect(fn () => bootChecks()->assert())
        ->toThrow(RuntimeException::class, 'activitylog.actions.log_activity must extend '.LogActivityAction::class.': it writes the server-side attribution.');
})->with(['spatie action' => [SpatieLogActivityAction::class], 'null' => [null]]);

it('keeps production boot checks active in a non-UTC application (A13)', function (): void {
    config()->set('app.timezone', 'Europe/Rome');
    config()->set('activitylog.enabled', false);

    expect(fn () => bootChecks('production')->assert())
        ->toThrow(RuntimeException::class, 'activitylog.enabled must be true in production:');
});

it('fails in production when the log is turned off (A9)', function (mixed $enabled): void {
    config()->set('activitylog.enabled', $enabled);

    expect(fn () => bootChecks('production')->assert())
        ->toThrow(RuntimeException::class, 'activitylog.enabled must be true in production: security events must not be turned off.');
})->with(['false' => [false], 'null' => [null], 'string' => ['true'], 'zero' => [0]]);

it('fails in production when the log is buffered after the response (A9)', function (mixed $bufferEnabled): void {
    config()->set('activitylog.buffer.enabled', $bufferEnabled);

    expect(fn () => bootChecks('production')->assert())
        ->toThrow(RuntimeException::class, 'activitylog.buffer.enabled must be false in production: buffered security events are lost when the process dies.');
})->with(['true' => [true], 'string' => ['1'], 'one' => [1]]);

it('allows a disabled or buffered log outside production', function (): void {
    config()->set('activitylog.enabled', false);
    config()->set('activitylog.buffer.enabled', true);

    bootChecks()->assert();

    expect(true)->toBeTrue();
});

it('fails when the clean action does not extend the package clean action', function (mixed $actionClass): void {
    config()->set('activitylog.actions.clean_log', $actionClass);

    expect(fn () => bootChecks()->assert())
        ->toThrow(RuntimeException::class, 'activitylog.actions.clean_log must extend '.CleanActivityLogAction::class.': it applies the two retention floors.');
})->with(['spatie action' => [Spatie\Activitylog\Actions\CleanActivityLogAction::class], 'null' => [null]]);

it('stops on the user agent length key renamed before 1.0', function (): void {
    config()->set('audit.user_agent_max', 256);

    expect(fn () => bootChecks()->assert())
        ->toThrow(RuntimeException::class, 'audit.user_agent_max was renamed to audit.user_agent_max_length: rename the key in config/audit.php.');
});

it('stops on the purge config block renamed to prune before 1.0', function (): void {
    config()->set('audit.purge', ['schedule' => false]);

    expect(fn () => bootChecks()->assert())
        ->toThrow(RuntimeException::class, 'audit.purge was renamed to audit.prune: rename the block in config/audit.php.');
});

it('rejects invalid audit configuration in every environment', function (string $key, mixed $value, string $message): void {
    config()->set($key, $value);

    expect(fn () => bootChecks()->assert())->toThrow(InvalidArgumentException::class, $message);
})->with([
    ['audit.retention_days', '365', 'audit.retention_days must be an integer between 1 and 365000 days.'],
    ['audit.chain.keyed', 'true', 'audit.chain.keyed must be true or false.'],
    ['audit.user_agent_max_length', '512', 'audit.user_agent_max_length must be a positive integer.'],
    ['audit.user_agent_max_length', 0, 'audit.user_agent_max_length must be a positive integer.'],
    ['audit.sensitive_attributes', 'password', 'audit.sensitive_attributes must be a list of attribute names.'],
    ['audit.sensitive_attributes', [42], 'audit.sensitive_attributes must be a list of attribute names.'],
]);

it('rejects invalid erasure and morph configuration at boot', function (string $key, mixed $value, string $exceptionClass, string $message): void {
    config()->set($key, $value);

    expect(bootChecks()->assert(...))->toThrow($exceptionClass, $message);
})->with([
    'personal keys scalar' => ['audit.personal_keys', 'email', InvalidArgumentException::class, 'audit.personal_keys must be a list of property keys.'],
    'personal keys map' => ['audit.personal_keys', ['address' => 'email'], InvalidArgumentException::class, 'audit.personal_keys must be a list of property keys.'],
    'personal keys member' => ['audit.personal_keys', [42], InvalidArgumentException::class, 'audit.personal_keys must be a list of property keys.'],
    'blank subject column' => ['audit.columns.subject_id', '', InvalidArgumentException::class, 'audit.columns.subject_id must name a column.'],
    'missing causer column' => ['audit.columns.causer_id', null, InvalidArgumentException::class, 'audit.columns.causer_id must name a column.'],
    'tombstone array' => ['audit.erasure_tombstone', ['bad-config'], LogicException::class, 'The audit erasure tombstone must be a string.'],
    'blank tombstone' => ['audit.erasure_tombstone', ' ', InvalidArgumentException::class, 'audit.erasure_tombstone must not be empty.'],
]);

it('validates dedicated signing configuration at boot', function (mixed $current, mixed $previous, string $message): void {
    config()->set('audit.chain.key', $current);
    config()->set('audit.chain.previous_keys', $previous);

    expect(bootChecks()->assert(...))->toThrow(InvalidArgumentException::class, $message);
})->with([
    'short key' => ['short', [], 'audit.chain.key must supply 32 key bytes.'],
    'invalid base64' => ['base64:invalid!', [], 'audit.chain.key must supply 32 key bytes.'],
    'previous keys scalar' => [str_repeat('k', 32), 'old-key', 'audit.chain.previous_keys must be a list of keys.'],
    'previous keys map' => [str_repeat('k', 32), ['old' => str_repeat('o', 32)], 'audit.chain.previous_keys must be a list of keys.'],
    'invalid previous key' => [str_repeat('k', 32), ['short'], 'audit.chain.previous_keys must supply 32 key bytes.'],
]);

it('rejects invalid Laravel key material selected for signing at boot', function (string $key, mixed $value, string $message): void {
    config()->set($key, $value);

    expect(bootChecks()->assert(...))->toThrow(InvalidArgumentException::class, $message);
})->with([
    'short app key' => ['app.key', 'short', 'app.key must supply 16 or 32 key bytes.'],
    'invalid previous app key' => ['app.previous_keys', ['short'], 'app.previous_keys must supply 16 or 32 key bytes.'],
]);

it('allows initial Laravel key generation when the app key has not been configured', function (?string $appKey): void {
    config()->set('app.key', $appKey);

    bootChecks()->assert();

    expect(true)->toBeTrue();
})->with(['unset app key' => [null], 'empty app key' => ['']]);

it('validates audit signing values at boot even when unused', function (bool $isKeyed, mixed $current, mixed $previous, string $message): void {
    config()->set('audit.chain.keyed', $isKeyed);
    config()->set('audit.chain.key', $current);
    config()->set('audit.chain.previous_keys', $previous);

    expect(bootChecks()->assert(...))->toThrow(InvalidArgumentException::class, $message);
})->with([
    'short dedicated key in unkeyed mode' => [false, 'short', [], 'audit.chain.key must supply 32 key bytes.'],
    'blank dedicated key in unkeyed mode' => [false, '', [], 'audit.chain.key must supply 32 key bytes.'],
    'previous keys scalar in unkeyed mode' => [false, null, 'old-key', 'audit.chain.previous_keys must be a list of keys.'],
    'previous keys scalar with app key' => [true, null, 'old-key', 'audit.chain.previous_keys must be a list of keys.'],
    'short previous key with app key' => [true, null, ['short'], 'audit.chain.previous_keys must supply 32 key bytes.'],
]);
