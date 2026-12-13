<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Illuminate\Contracts\Auth\Factory as AuthFactory;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Model;
use Qiick\Audit\Audit;
use Qiick\Settings\Contracts\SettingsChangeRecorderContract;
use Qiick\Settings\Data\SettingChangeData;
use Spatie\Activitylog\Support\ActivityLogger;

/**
 * Records every `qiick/laravel-settings` write in the activity log, so every
 * product keeps the same settings history (decision of 2026-12-01).
 *
 * Settings calls it inside the write transaction, once per key: the row
 * commits or rolls back with the setting. Each row is in the `settings` log,
 * with the operation (`created`, `updated`, `cleared`) as its event, the old
 * and new value as `attribute_changes` (settings already masks a secret as
 * `[redacted]`, and the secret floor still applies), the natural key in
 * `properties.setting`, and the organisation stamped through
 * {@see Audit::inOrganisation()}. A user's own setting has that user as its
 * subject, so the anonymiser treats the row as theirs at erasure; their
 * internal user key is never copied into `properties`.
 *
 * The provider binds it only when laravel-settings is installed, with
 * `bind`, so it replaces the settings no-op in either provider order; a
 * product binding registered after the packages wins.
 *
 * @internal
 */
final readonly class SettingsChangeLogService implements SettingsChangeRecorderContract
{
    public const string LOG_NAME = 'settings';

    public function __construct(
        private Container $container,
        private AuthFactory $auth,
    ) {}

    public function record(SettingChangeData $change): void
    {
        // A fresh logger per row: Spatie's logger holds the activity it is building.
        $logger = $this->container->make(ActivityLogger::class)
            ->useLog(self::LOG_NAME)
            ->event($change->operation)
            ->withChanges([
                'attributes' => [$change->key => $change->newValue],
                'old' => [$change->key => $change->oldValue],
            ])
            ->withProperties(['setting' => [
                'scope' => $change->scope,
                // A user key is internal; the subject identifies the user instead.
                'scope_id' => $change->scope === 'user' ? null : $change->scopeId,
                'organisation_id' => $change->organisationId,
                'group' => $change->group,
                'key' => $change->key,
                'revision' => $change->revision,
                'is_secret' => $change->isSecret,
            ]]);

        if ($change->organisationId !== null) {
            $logger->tap(Audit::inOrganisation($change->organisationId));
        }

        $owner = $change->scope === 'user' ? $this->user($change->scopeId) : null;

        if ($owner !== null) {
            $logger->performedOn($owner);
        }

        $logger->log('settings.'.$change->operation);
    }

    /** The settings owner through the default guard's user provider, when it is an Eloquent model. */
    private function user(string $userKey): ?Model
    {
        $guard = $this->auth->guard();
        // A custom guard may have no user provider; then the row simply has no subject.
        $provider = method_exists($guard, 'getProvider') ? $guard->getProvider() : null;
        $user = $provider instanceof UserProvider ? $provider->retrieveById($userKey) : null;

        return $user instanceof Model ? $user : null;
    }
}
