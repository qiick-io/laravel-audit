<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\SettingsChangeLogService;
use Qiick\Audit\Tests\Support\CreatesKeyedRecordTables;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;
use Qiick\Settings\Contracts\SettingsChangeRecorderContract;
use Qiick\Settings\Data\SettingChangeData;

/*
 * The settings history (decision 2026-12-01): when laravel-settings is
 * installed (here its contract's test double), every settings write becomes
 * one row of the `settings` log, in the same shape in every product.
 */

uses(DatabaseMigrations::class);

beforeEach(function (): void {
    CreatesKeyedRecordTables::create();
    Relation::morphMap(['user' => AuthenticatableRecord::class]);
    config(['auth.providers.users.model' => AuthenticatableRecord::class]);
});

afterEach(function (): void {
    Relation::morphMap([], false);
});

function settingChange(array $overrides = []): SettingChangeData
{
    return new SettingChangeData(...array_replace([
        'scope' => 'instance',
        'scopeId' => '',
        'organisationId' => null,
        'group' => 'app',
        'key' => 'theme',
        'operation' => SettingChangeData::UPDATED,
        'oldValue' => 'light',
        'newValue' => 'dark',
        'isSecret' => false,
        'revision' => 4,
        'actorPublicId' => null,
    ], $overrides));
}

it('is bound for laravel-settings when that package is installed', function (): void {
    expect(app(SettingsChangeRecorderContract::class))->toBeInstanceOf(SettingsChangeLogService::class);
});

it('logs a change with its operation, old and new value and natural key', function (): void {
    app(SettingsChangeRecorderContract::class)->record(settingChange());

    $activity = Activity::query()->sole();

    expect($activity->log_name)->toBe('settings')
        ->and($activity->event)->toBe('updated')
        ->and($activity->description)->toBe('settings.updated')
        // MySQL stores JSON objects with their own key order, so the two sides are compared one by one.
        ->and($activity->attribute_changes?->get('attributes'))->toBe(['theme' => 'dark'])
        ->and($activity->attribute_changes?->get('old'))->toBe(['theme' => 'light'])
        // toEqual: MySQL returns JSON object keys in its own order.
        ->and($activity->properties?->toArray()['setting'])->toEqual([
            'scope' => 'instance', 'scope_id' => '', 'organisation_id' => null, 'group' => 'app',
            'key' => 'theme', 'revision' => 4, 'is_secret' => false,
        ])
        ->and($activity->organisation_id)->toBeNull()
        ->and($activity->subject_id)->toBeNull();
});

it('makes a user’s own setting theirs and stamps the organisation, without copying the user key', function (): void {
    $user = AuthenticatableRecord::query()->create(['name' => 'Ada Lovelace']);

    app(SettingsChangeRecorderContract::class)->record(settingChange([
        'scope' => 'user',
        'scopeId' => (string) $user->getKey(),
        'organisationId' => 'AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE',
        'operation' => SettingChangeData::CREATED,
        'oldValue' => null,
    ]));

    $activity = Activity::query()->sole();

    expect($activity->subject_type)->toBe('user')
        ->and((string) $activity->subject_id)->toBe((string) $user->getKey())
        ->and($activity->organisation_id)->toBe('aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee')
        ->and($activity->event)->toBe('created')
        ->and($activity->properties?->toArray()['setting']['scope_id'])->toBeNull();
});

it('never logs a secret value and leaves an unknown user as no subject', function (): void {
    app(SettingsChangeRecorderContract::class)->record(settingChange([
        'scope' => 'user',
        'scopeId' => '999999',
        'key' => 'api_token',
        'oldValue' => SettingChangeData::REDACTED,
        'newValue' => null,
        'operation' => SettingChangeData::CLEARED,
        'isSecret' => true,
    ]));

    $activity = Activity::query()->sole();

    // The secret floor also redacts by key name, so even the cleared side reads `[redacted]`.
    expect($activity->attribute_changes?->get('attributes'))->toBe(['api_token' => '[redacted]'])
        ->and($activity->attribute_changes?->get('old'))->toBe(['api_token' => '[redacted]'])
        ->and($activity->subject_id)->toBeNull()
        ->and($activity->properties?->toArray()['setting']['is_secret'])->toBeTrue();
});

it('lets erasure scrub a user’s setting values, because the row is about them', function (): void {
    $user = AuthenticatableRecord::query()->create(['name' => 'Ada Lovelace']);
    app(SettingsChangeRecorderContract::class)->record(settingChange([
        'scope' => 'user',
        'scopeId' => (string) $user->getKey(),
        'key' => 'signature',
        'oldValue' => null,
        'newValue' => 'Reply to ada@example.test',
        'operation' => SettingChangeData::CREATED,
    ]));

    app(AuditAnonymiserContract::class)->anonymise(new ErasureSubjectData([MorphReferenceData::of($user)], 'erased', ['ada@example.test']));

    // Erasure also records itself in the chain, so read the settings row by its log.
    $settingsActivity = Activity::query()->where('log_name', SettingsChangeLogService::LOG_NAME)->sole();

    expect(json_encode($settingsActivity->attribute_changes, JSON_THROW_ON_ERROR))->toContain('Reply to erased')->not->toContain('ada@example.test');
});

it('gives no subject when the guard returns a user that is not a model, or has no user provider', function (Closure $configureGuard): void {
    $user = AuthenticatableRecord::query()->create(['name' => 'Ada Lovelace']);
    $configureGuard();

    app(SettingsChangeRecorderContract::class)->record(settingChange(['scope' => 'user', 'scopeId' => (string) $user->getKey()]));

    expect(Activity::query()->sole()->subject_id)->toBeNull();
})->with([
    'database provider' => function (): void {
        config(['auth.providers.users' => ['driver' => 'database', 'table' => 'integer_keyed_records']]);
        app('auth')->forgetGuards();
    },
    'custom guard' => function (): void {
        // A guard with no getProvider(), as a token or API-key guard may be.
        app('auth')->extend('settings-test', fn (): Guard => new class implements Guard
        {
            public function check(): bool
            {
                return false;
            }

            public function guest(): bool
            {
                return true;
            }

            public function user(): ?Authenticatable
            {
                return null;
            }

            public function id(): null
            {
                return null;
            }

            public function validate(array $credentials = []): bool
            {
                return false;
            }

            public function hasUser(): bool
            {
                return false;
            }

            public function setUser(Authenticatable $user): static
            {
                return $this;
            }
        });
        config(['auth.guards.web' => ['driver' => 'settings-test']]);
        app('auth')->forgetGuards();
    },
]);
