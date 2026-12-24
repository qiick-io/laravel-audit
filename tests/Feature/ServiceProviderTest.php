<?php

declare(strict_types=1);

use Illuminate\Support\ServiceProvider;
use Qiick\Audit\Anonymisation\ActivityAnonymiser;
use Qiick\Audit\Contracts\AuditActorResolverContract;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Contracts\OrganisationResolverContract;
use Qiick\Audit\Data\AuditActorData;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Export\AuditExporter;
use Qiick\Audit\Laravel\AuditServiceProvider;
use Qiick\Audit\Resolvers\NullOrganisationResolver;
use Qiick\Audit\Resolvers\RequestAttributeActorResolver;
use Qiick\Audit\Testing\FakeAuditActorResolver;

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
    $resolver = new FakeAuditActorResolver($actor);

    app()->instance(AuditActorResolverContract::class, $resolver);

    expect(app(AuditActorResolverContract::class)->current())->toBe($actor);
});

it('publishes the config under the audit-config tag', function (): void {
    $publishedPaths = ServiceProvider::pathsToPublish(AuditServiceProvider::class, 'audit-config');

    expect(array_map(realpath(...), array_keys($publishedPaths)))->toBe([realpath(dirname(__DIR__, 2).'/config/audit.php')])
        ->and(array_values($publishedPaths))->toBe([config_path('audit.php')]);
});

it('registers the eraser and the exporter', function (): void {
    expect(app()->bound(AuditEraser::class))->toBeTrue()
        ->and(app()->bound(AuditExporter::class))->toBeTrue();
});

it('refuses a chain block or a chain switch of the wrong type at boot', function (string $key, mixed $value, string $message): void {
    config([$key => $value]);

    expect(fn () => app()->getProvider(AuditServiceProvider::class)->boot())->toThrow(InvalidArgumentException::class, $message);
})->with([
    'block' => ['audit.chain', 'on', 'audit.chain must be an array.'],
    'switch' => ['audit.chain.schedule', 'true', 'audit.chain.schedule must be true or false.'],
]);
