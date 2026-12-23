<?php

declare(strict_types=1);

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use Illuminate\Database\DeadlockException;
use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\Audit\Data\AuditActorData;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Export\AuditExporter;
use Qiick\Audit\Laravel\AuditBootChecks;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\ActivityChainService;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;

/*
 * Findings of the rc.9 aggressive test pass. Each test states the behaviour
 * the package documents or needs.
 */
uses(DatabaseMigrations::class);

function latestStoredActivity(): stdClass
{
    /** @var stdClass $row */
    $row = DB::table('activity_log')->orderByDesc('id')->first();

    return $row;
}

it('writes a row through Eloquent only with the secret floor, server attribution and the current format', function (): void {
    Activity::query()->create([
        'log_name' => ' AUTH ',
        'description' => 'direct create',
        'properties' => ['password' => 'hunter2', 'ip' => '6.6.6.6', 'api_key_id' => 'forged'],
        'created_at' => '2001-01-01 00:00:00',
    ]);

    $row = latestStoredActivity();

    expect($row->properties)->not->toContain('hunter2')
        ->and($row->properties)->not->toContain('6.6.6.6')
        ->and($row->properties)->not->toContain('forged')
        ->and($row->log_name)->toBe('auth')
        ->and((int) $row->schema_version)->toBe(Activity::currentSchemaVersion())
        ->and($row->created_at)->not->toStartWith('2001');
});

it('does not let tap() choose the primary key or mark a new row as anonymised', function (): void {
    activity()->tap(function (Activity $activity): void {
        $activity->setAttribute('id', 999_999);
        $activity->setAttribute('anonymised_at', '2001-01-01 00:00:00');
    })->log('tap');

    $row = latestStoredActivity();

    expect((int) $row->id)->not->toBe(999_999)
        ->and($row->anonymised_at)->toBeNull();
});

it('stores the whole description, log name and event when they contain a NUL byte', function (): void {
    // PostgreSQL cuts a text value at the first NUL byte without an error.
    activity("au\0th")->event("lo\0gin")->log("User Mallory\0 was granted the admin role by root");

    $row = latestStoredActivity();

    expect($row->description)->toEndWith('was granted the admin role by root')
        ->and($row->description)->not->toContain("\0")
        ->and($row->log_name)->toBe('auth')
        ->and($row->event)->toBe('login');
});

it('still records the event when a property holds malformed UTF-8', function (): void {
    activity('auth')->event('login_failed')->withProperties(['identifier' => "ada\xff@example.com"])->log('Failed sign-in');

    $row = DB::table('activity_log')->where('event', 'login_failed')->sole();
    $properties = json_decode((string) $row->properties, true, flags: JSON_THROW_ON_ERROR);

    expect($properties['identifier'])->toBe("ada\u{FFFD}@example.com");
});

it('stores a description longer than 65,535 bytes on every engine', function (): void {
    activity()->log(str_repeat('é', 40_000));

    expect(mb_strlen((string) latestStoredActivity()->description))->toBe(40_000);
});

it('refuses an empty secret name or part, which would redact every property', function (string $configKey, array $value): void {
    config()->set($configKey, $value);

    expect(fn () => (new AuditBootChecks(app(ConfigRepository::class), false))->assert())
        ->toThrow(InvalidArgumentException::class);
})->with([
    'empty part' => ['audit.sensitive_parts', ['']],
    'punctuation-only part' => ['audit.sensitive_parts', ['_']],
    'empty attribute' => ['audit.sensitive_attributes', ['']],
]);

it('refuses at boot a tombstone that erasure refuses later', function (string $tombstone): void {
    config()->set('audit.erasure_tombstone', $tombstone);

    expect(fn () => (new AuditBootChecks(app(ConfigRepository::class), false))->assert())
        ->toThrow(InvalidArgumentException::class);
})->with(['x@y.zz', '12345678']);

it('scrubs an email address with an internationalised domain from the person\'s own row', function (): void {
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
    Relation::morphMap(['user' => AuthenticatableRecord::class]);

    DB::table('activity_log')->insert([
        'public_id' => (string) Str::uuid7(),
        'log_name' => 'auth',
        'description' => 'Contact changed to jürgen@müller.de',
        'subject_type' => 'user',
        'subject_id' => '42',
        'schema_version' => 2,
        'created_at' => '2026-11-25 12:00:00',
    ]);

    app(AuditEraser::class)->erase('42', (string) Str::uuid7(), AuditEraser::DELETE);

    expect(DB::table('activity_log')->where('log_name', 'auth')->value('description'))->not->toContain('müller.de');

    Relation::morphMap([], false);
});

it('streams an export without holding every stored row in memory', function (): void {
    config()->set('auth.providers.users.model', AuthenticatableRecord::class);
    Relation::morphMap(['user' => AuthenticatableRecord::class]);
    $userPublicId = (string) Str::uuid7();

    for ($index = 0; $index < 40; $index++) {
        activity()->performedOn((new AuthenticatableRecord)->forceFill(['id' => 42]))->log('export row '.$index);
    }

    $before = memory_get_usage(true);
    $exported = 0;

    foreach (app(AuditExporter::class)->export('42', $userPublicId)['activity_log']['rows'] as $exportedRow) {
        $exported++;
        expect($exportedRow['scope'])->toBe('own');
    }

    expect($exported)->toBe(40)
        ->and(memory_get_usage(true) - $before)->toBeLessThan(8_000_000);

    Relation::morphMap([], false);
});

it('refuses an api key prefix long enough to be the whole key, and a padded numeric creator', function (): void {
    expect(fn () => new AuditActorData(null, 'api_key', apiKeyPrefix: str_repeat('a', 33)))
        ->toThrow(InvalidArgumentException::class, 'api_key_prefix must be at most 32 characters.')
        ->and(fn () => new AuditActorData(null, 'api_key', apiKeyCreatedBy: ' 12 '))
        ->toThrow(InvalidArgumentException::class, 'api_key_created_by must be the creator\'s public id, never an internal id.');
});

it('stops a losing seal run cleanly when the database reports a deadlock', function (Closure $deadlock): void {
    config()->set('audit.signing_key', str_repeat('k', 32));
    config()->set('audit.signing_key_id', 'k1');

    DB::table('activity_log')->insert([
        'public_id' => (string) Str::uuid7(),
        'log_name' => 'auth',
        'description' => 'deadlock candidate',
        'schema_version' => Activity::currentSchemaVersion(),
        'created_at' => now('UTC')->subMinutes(ActivityChainService::SEAL_DELAY_MINUTES + 1)->format('Y-m-d H:i:s'),
    ]);

    $shouldDeadlock = true;
    DB::connection()->beforeExecuting(function (string $sql) use (&$shouldDeadlock, $deadlock): void {
        if ($shouldDeadlock && str_starts_with(strtolower($sql), 'update')) {
            throw $deadlock($sql);
        }
    });

    $result = (new ActivityChainService)->seal();
    $shouldDeadlock = false;

    expect($result['sealed'])->toBe(0)
        ->and($result['failed_chains'])->toBe([]);
})->with([
    'deadlock exception' => [fn (string $sql): Throwable => new DeadlockException('Deadlock found when trying to get lock', 40001)],
    'query exception' => [fn (string $sql): Throwable => new QueryException(
        'mysql',
        $sql,
        [],
        new PDOException('SQLSTATE[40001]: Serialization failure: 1213 Deadlock found when trying to get lock; try restarting transaction', 40001),
    )],
]);
