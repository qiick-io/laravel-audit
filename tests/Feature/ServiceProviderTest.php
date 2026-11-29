<?php

declare(strict_types=1);

use Illuminate\Support\ServiceProvider;
use Qiick\Audit\Anonymisation\ActivityAnonymiser;
use Qiick\Audit\Contracts\AuditActorResolver;
use Qiick\Audit\Contracts\AuditActorResolverContract;
use Qiick\Audit\Contracts\AuditAnonymiser;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Contracts\OrganisationResolver;
use Qiick\Audit\Contracts\OrganisationResolverContract;
use Qiick\Audit\Data\AuditActorData;
use Qiick\Audit\Laravel\AuditServiceProvider;
use Qiick\Audit\Resolvers\NullOrganisationResolver;
use Qiick\Audit\Resolvers\RequestAttributeActorResolver;

it('is registered by the test app', function (): void {
    expect(app()->getProviders(AuditServiceProvider::class))->toHaveCount(1);
});

it('merges the package defaults under the audit key', function (): void {
    expect(config('audit.user_agent_max_length'))->toBe(512)
        ->and(config('audit.retention_days'))->toBe(365)
        ->and(config('audit.security_log_names'))->toBe(['auth', 'security', 'access', 'api-keys'])
        ->and(config('audit.security_retention_days'))->toBe(730)
        ->and(config('audit.purge.schedule'))->toBeTrue()
        ->and(config('audit.migrations.load'))->toBeTrue()
        ->and(config('audit.columns'))->toBe([
            'subject_id' => 'subject_id',
            'causer_id' => 'causer_id',
        ])
        ->and(config('audit.sensitive_attributes'))->toBe([
            'password',
            'remember_token',
            'two_factor_secret',
            'two_factor_recovery_codes',
            'key_hash',
            'previous_key_hash',
            'secret',
            'token_hash',
            'private_key',
        ])
        ->and(config('audit.sensitive_parts'))->toBe([])
        ->and(config('audit.personal_keys'))->toBe([]);
});

it('resolves both the deprecated and the canonical contract names', function (): void {
    expect(app(AuditActorResolver::class))->toBeInstanceOf(RequestAttributeActorResolver::class)
        ->and(app(AuditActorResolverContract::class))->toBeInstanceOf(RequestAttributeActorResolver::class)
        ->and(app(OrganisationResolver::class))->toBeInstanceOf(NullOrganisationResolver::class)
        ->and(app(OrganisationResolverContract::class))->toBeInstanceOf(NullOrganisationResolver::class)
        ->and(app(AuditAnonymiser::class))->toBeInstanceOf(ActivityAnonymiser::class)
        ->and(app(AuditAnonymiserContract::class))->toBeInstanceOf(ActivityAnonymiser::class);
});

it('uses a product resolver bound under the deprecated name through the canonical contract', function (): void {
    $actor = new AuditActorData(null, 'web_session');
    $resolver = new class($actor) implements AuditActorResolver
    {
        public function __construct(private readonly AuditActorData $actor) {}

        public function current(): AuditActorData
        {
            return $this->actor;
        }
    };

    app()->instance(AuditActorResolver::class, $resolver);

    expect(app(AuditActorResolverContract::class)->current())->toBe($actor);
});

it('publishes the config under the audit-config tag', function (): void {
    $publishedPaths = ServiceProvider::pathsToPublish(AuditServiceProvider::class, 'audit-config');

    expect(array_map(realpath(...), array_keys($publishedPaths)))->toBe([realpath(dirname(__DIR__, 2).'/config/audit.php')])
        ->and(array_values($publishedPaths))->toBe([config_path('audit.php')]);
});
