<?php

declare(strict_types=1);

use Illuminate\Support\ServiceProvider;
use Qiick\Audit\Anonymisation\ActivityAnonymiser;
use Qiick\Audit\Contracts\AuditActorResolverContract;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Contracts\OrganisationResolverContract;
use Qiick\Audit\Data\AuditActorData;
use Qiick\Audit\Laravel\AuditServiceProvider;
use Qiick\Audit\Resolvers\NullOrganisationResolver;
use Qiick\Audit\Resolvers\RequestAttributeActorResolver;

it('is registered by the test app', function (): void {
    expect(app()->getProviders(AuditServiceProvider::class))->toHaveCount(1);
});

it('reads the migration switch from AUDIT_MIGRATIONS_LOAD', function (): void {
    putenv('AUDIT_MIGRATIONS_LOAD=false');

    try {
        $shippedConfig = require dirname(__DIR__, 2).'/config/audit.php';
    } finally {
        putenv('AUDIT_MIGRATIONS_LOAD');
    }

    expect($shippedConfig['migrations']['load'])->toBeFalse();
});

it('merges the package defaults under the audit key', function (): void {
    expect(config('audit.user_agent_max_length'))->toBe(512)
        ->and(config('audit.retention_days'))->toBe(365)
        ->and(config('audit.security_log_names'))->toBe(['auth', 'security', 'access', 'api-keys'])
        ->and(config('audit.security_retention_days'))->toBe(730)
        ->and(config('audit.prune.schedule'))->toBeTrue()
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

it('resolves every product-replaceable contract to its default', function (): void {
    expect(app(AuditActorResolverContract::class))->toBeInstanceOf(RequestAttributeActorResolver::class)
        ->and(app(OrganisationResolverContract::class))->toBeInstanceOf(NullOrganisationResolver::class)
        ->and(app(AuditAnonymiserContract::class))->toBeInstanceOf(ActivityAnonymiser::class);
});

it('keeps a product resolver bound under the canonical contract', function (): void {
    $actor = new AuditActorData(null, 'web_session');
    $resolver = new class($actor) implements AuditActorResolverContract
    {
        public function __construct(private readonly AuditActorData $actor) {}

        public function current(): AuditActorData
        {
            return $this->actor;
        }
    };

    app()->instance(AuditActorResolverContract::class, $resolver);

    expect(app(AuditActorResolverContract::class)->current())->toBe($actor);
});

it('publishes the config under the audit-config tag', function (): void {
    $publishedPaths = ServiceProvider::pathsToPublish(AuditServiceProvider::class, 'audit-config');

    expect(array_map(realpath(...), array_keys($publishedPaths)))->toBe([realpath(dirname(__DIR__, 2).'/config/audit.php')])
        ->and(array_values($publishedPaths))->toBe([config_path('audit.php')]);
});
