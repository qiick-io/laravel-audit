<?php

declare(strict_types=1);

use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Qiick\Audit\Actions\LogActivityAction;
use Qiick\Audit\Exceptions\AuditWriteException;
use Qiick\Audit\Exceptions\InvalidMorphIdException;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Tests\Support\Models\UuidKeyedRecord;
use Spatie\Activitylog\Models\Activity as SpatieActivity;
use Spatie\Activitylog\Support\ActivityBuffer;

uses(DatabaseMigrations::class);

beforeEach(function (): void {
    config()->set('activitylog.buffer.enabled', true);
});

it('fills public_id before the buffer takes the row', function (): void {
    $activity = new Activity;

    app(LogActivityAction::class)->execute($activity, 'buffered');

    expect($activity->public_id)->toBeString()->toHaveLength(36)
        ->and($activity->schema_version)->toBe(2)
        ->and(app(ActivityBuffer::class)->count())->toBe(1);
});

it('refuses an activity model that does not extend the package model', function (): void {
    expect(fn () => app(LogActivityAction::class)->execute(new SpatieActivity, 'buffered'))
        ->toThrow(LogicException::class, 'activitylog.activity_model must extend '.Activity::class.'.');

    expect(app(ActivityBuffer::class)->count())->toBe(0);
});

it('writes the current schema_version over a caller value and the column default', function (): void {
    config()->set('activitylog.buffer.enabled', false);

    activity()->tap(function (Activity $activity): void {
        $activity->schema_version = 0;
    })->log('forged legacy shape');

    expect(Activity::query()->sole()->schema_version)->toBe(2);
});

it('replaces a public_id the caller set', function (): void {
    config()->set('activitylog.buffer.enabled', false);

    activity()->tap(function (Activity $activity): void {
        $activity->public_id = '0193a3b0-7c1d-7000-8000-00000000beef';
    })->log('forged id');

    expect(Activity::query()->sole()->public_id)->not->toBe('0193a3b0-7c1d-7000-8000-00000000beef');
});

it('A1: redacts property secrets by key and value before saving or buffering', function (bool $isBuffered): void {
    config()->set('activitylog.buffer.enabled', $isBuffered);

    activity()->withProperties([
        'password' => 'example password',
        'nested' => (object) [
            'api_token' => 'example token',
            'dotted.clientSecret' => 'example client secret',
            'p.a.s.s.w.o.r.d' => 'example password',
            'adapter.pin' => 'example pin',
            'headers' => ['received Bearer sample-credential.', 'Bearer abc', 'Basic '.base64_encode('sample:credential')],
            'webhook' => 'whsec_c2FtcGxlLWtleS1tYXRlcmlhbA==',
            'url' => 'https://user:example-password@example.test/path',
            'key' => "-----BEGIN RSA PRIVATE KEY-----\nexample",
            'attempt_count' => 3,
        ],
        'detail' => 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.example',
        'ordinary' => 'Bearer authentication enabled',
        'otherText' => 'Basic authentication enabled',
    ])->log('received :properties.detail');
    app(ActivityBuffer::class)->flush();

    $stored = Activity::query()->sole();
    expect($stored->description)->toBe('received :properties.detail')
        ->and($stored->properties->all())->toEqual([
            'password' => '[redacted]',
            'nested' => [
                'api_token' => '[redacted]',
                'dotted.clientSecret' => '[redacted]',
                'p.a.s.s.w.o.r.d' => '[redacted]',
                'adapter.pin' => '[redacted]',
                'headers' => ['[redacted]', '[redacted]', '[redacted]'],
                'webhook' => '[redacted]',
                'url' => '[redacted]',
                'key' => '[redacted]',
                'attempt_count' => 3,
            ],
            'detail' => '[redacted]',
            'ordinary' => 'Bearer authentication enabled',
            'otherText' => 'Basic authentication enabled',
            'actor_kind' => 'unattended',
        ]);
})->with(['stored directly' => false, 'buffered' => true]);

it('A1: redacts credential properties independently of their JSON type', function (): void {
    config()->set('activitylog.buffer.enabled', false);

    $secrets = [
        'new_password' => 12345678,
        'mfa_token' => 123456,
        'reset_token' => 'example',
        'api_token' => 99.5,
        'verification_pin' => '4321',
        'pin_code' => 4321,
        'recovery_token' => true,
        'pending_token' => null,
        'resetPin' => 4321,
        'pinCode' => 4321,
        'PINCode' => 4321,
        'pin1' => 4321,
        'pins' => [4321],
        'otp_value' => 4321,
        'cvv_code' => 123,
        'cvc_value' => 123,
        'iban_number' => 12345678,
        'api_token.value_count' => 3,
        'p.a.s.s.w.o.r.d.value_count' => 3,
    ];

    activity()->withProperties([...$secrets, 'nested' => $secrets, 'token_count' => 3, 'shipping' => 'standard'])->log('Account credentials updated');

    $properties = Activity::query()->sole()->properties;
    $redacted = collect(array_fill_keys(array_keys($secrets), '[redacted]'))->sortKeys()->all();

    expect($properties->only(array_keys($secrets))->sortKeys()->all())->toBe($redacted)
        ->and(collect($properties->get('nested'))->sortKeys()->all())->toBe($redacted)
        ->and($properties->get('token_count'))->toBe(3)
        ->and($properties->get('shipping'))->toBe('standard');
});

it('A1: keeps numeric, boolean and null property metadata under credential-related keys', function (): void {
    config()->set('activitylog.buffer.enabled', false);

    activity()->withProperties([
        'revoked_access_token_count' => 12,
        'revoked_refresh_token_count' => 0,
        'revoked_authorization_code_count' => 7,
        'context' => [
            'session_duration' => 1.5,
            'credential_revoked' => true,
            'token_present' => false,
            'authorization_id' => null,
            'token_id' => 'example-identifier',
            'session_id' => 'example-session',
            'credential_label' => 'example-label',
            'credential_values' => ['example'],
            'authorization_header' => 'example-header',
            'otp' => 123456,
        ],
    ])->log('Member credentials revoked');

    $stored = Activity::query()->sole();
    $context = $stored->properties->get('context');
    expect($stored->properties->get('revoked_access_token_count'))->toBe(12)
        ->and($stored->properties->get('revoked_refresh_token_count'))->toBe(0)
        ->and($stored->properties->get('revoked_authorization_code_count'))->toBe(7)
        ->and($context['session_duration'])->toBe(1.5)
        ->and($context['credential_revoked'])->toBeTrue()
        ->and($context['token_present'])->toBeFalse()
        ->and($context['authorization_id'])->toBeNull()
        ->and($context['token_id'])->toBe('[redacted]')
        ->and($context['session_id'])->toBe('[redacted]')
        ->and($context['credential_label'])->toBe('[redacted]')
        ->and($context['credential_values'])->toBe('[redacted]')
        ->and($context['authorization_header'])->toBe('[redacted]')
        ->and($context['otp'])->toBe('[redacted]');
});

it('clears the reserved columns a caller set through tap() (issue #34)', function (bool $isBuffered): void {
    config()->set('activitylog.buffer.enabled', $isBuffered);

    activity()->tap(function (Activity $activity): void {
        $activity->trace_id = str_repeat('f', 32);
        $activity->content_hash = str_repeat('a', 64);
        $activity->previous_hash = str_repeat('b', 64);
        $activity->chain_key = 'caller-chain';
        $activity->chain_partition = 'caller-partition';
        $activity->chain_position = 999;
        $activity->is_erasure_record = true;
        $activity->personal_digest = 'sha256:v1:'.str_repeat('c', 64);
        $activity->personal_salt = str_repeat('d', 32);
        $activity->batch_uuid = '0193a3b0-7c1d-7000-8000-00000000babe';
        // A row is never born under legal hold: a hold would keep it from erasure.
        $activity->retain_until = '2099-01-01 00:00:00';
    })->log('forged reserved columns');

    app(ActivityBuffer::class)->flush();

    $stored = Activity::query()->sole();
    expect($stored->only(['trace_id', 'content_hash', 'previous_hash', 'chain_key', 'personal_digest', 'personal_salt', 'batch_uuid', 'retain_until', 'chain_position']))
        ->toBe(['trace_id' => null, 'content_hash' => null, 'previous_hash' => null, 'chain_key' => null, 'personal_digest' => null, 'personal_salt' => null, 'batch_uuid' => null, 'retain_until' => null, 'chain_position' => null])
        ->and((bool) $stored->getRawOriginal('is_erasure_record'))->toBeFalse()
        ->and($stored->getRawOriginal('chain_partition'))->toBe('');
})->with(['stored directly' => false, 'buffered' => true]);

it('writes and serialises UTC timestamps in a non-UTC application (A13)', function (bool $isBuffered): void {
    config()->set('activitylog.buffer.enabled', $isBuffered);
    config()->set('app.timezone', 'Europe/Rome');
    $previousTimezone = date_default_timezone_get();
    date_default_timezone_set('Europe/Rome');

    try {
        $this->travelTo(now('UTC')->setDate(2026, 12, 1)->setTime(12, 0));
        activity()->tap(function (Activity $activity): void {
            $activity->updated_at = now('Europe/Rome')->addDay();
        })->log('stored in UTC');
        app(ActivityBuffer::class)->flush();

        $activity = Activity::query()->sole();
        expect($activity->getRawOriginal('created_at'))->toBe('2026-12-01 12:00:00')
            ->and($activity->getRawOriginal('updated_at'))->toBe('2026-12-01 12:00:00')
            ->and($activity->toArray()['created_at'])->toBe('2026-12-01T12:00:00.000000Z')
            ->and($activity->toArray()['updated_at'])->toBe('2026-12-01T12:00:00.000000Z');
    } finally {
        date_default_timezone_set($previousTimezone);
    }
})->with(['stored directly' => false, 'buffered' => true]);

it('rejects invalid morph ids before storing or buffering an audit row', function (string $role, string $key, bool $isBuffered): void {
    config()->set('activitylog.buffer.enabled', $isBuffered);
    if ($role === 'renamed subject') {
        config()->set('audit.columns.subject_id', 'subject_ref');
    }

    $model = new UuidKeyedRecord(['id' => $key]);
    $logger = activity();

    if ($role === 'causer') {
        $logger->causedBy($model);
    } else {
        $logger->performedOn($model);
    }

    expect(fn () => $logger->log('invalid audit reference'))
        ->toThrow(InvalidMorphIdException::class, 'A morph ref id must have 1 to 64 characters.');

    expect(app(ActivityBuffer::class)->count())->toBe(0)
        ->and(Activity::query()->count())->toBe(0);
})->with([
    ['subject', '', false],
    ['subject', str_repeat('å', 65), false],
    ['causer', str_repeat('k', 65), true],
    ['renamed subject', str_repeat('k', 65), false],
]);

it('stores a 64-character morph id unchanged', function (): void {
    config()->set('activitylog.buffer.enabled', false);
    $key = str_repeat('å', 64);
    $model = new UuidKeyedRecord(['id' => $key]);

    activity()->performedOn($model)->causedBy($model)->log('maximum length key');

    expect(Activity::query()->sole()->subject_id)->toBe($key)
        ->and(Activity::query()->sole()->causer_id)->toBe($key);
});

it('keeps only safe database codes when an audit insert fails', function (bool $isBuffered, ?array $errorInfo, array $expectedContext, string|int $exceptionCode = 0): void {
    config()->set('activitylog.buffer.enabled', $isBuffered);
    $driverException = new class($exceptionCode) extends PDOException
    {
        public function __construct(string|int $exceptionCode)
        {
            parent::__construct('private driver detail');
            $this->code = $exceptionCode;
        }
    };
    $driverException->errorInfo = $errorInfo;
    $connection = DB::connection();
    $connection->beforeExecuting(function (string $sql, array $bindings) use ($connection, $driverException): void {
        if (str_starts_with(strtolower($sql), 'insert')) {
            throw new QueryException($connection->getName(), $sql, $bindings, $driverException);
        }
    });
    $subject = new UuidKeyedRecord(['id' => 'private-subject-key']);

    try {
        activity()->performedOn($subject)->log('failed write');

        if ($isBuffered) {
            app(ActivityBuffer::class)->flush();
        }

        test()->fail('The insert failure was swallowed.');
    } catch (AuditWriteException $exception) {
        expect($exception->getMessage())->toStartWith('The audit log could not write its database row')
            ->and($exception->getPrevious())->toBeNull()
            ->and($exception->context())->toBe($expectedContext)
            ->and((string) $exception)->not->toContain('private-subject-key', 'private driver detail', 'insert into');
    }
})->with(['direct' => false, 'buffered' => true])->with([
    'data too long' => [['22001', 1406, 'private driver detail'], ['sql_state' => '22001', 'driver_error_code' => 1406]],
    'deadlock' => [['40001', '1213', 'private driver detail'], ['sql_state' => '40001', 'driver_error_code' => '1213']],
    'signed driver code' => [['23000', '-803'], ['sql_state' => '23000', 'driver_error_code' => '-803']],
    'SQLSTATE from the exception code' => [null, ['sql_state' => '40P01', 'driver_error_code' => null], '40P01'],
    'unavailable codes' => [null, ['sql_state' => null, 'driver_error_code' => null]],
    'malformed metadata' => [['private-subject-key', 'private driver detail'], ['sql_state' => null, 'driver_error_code' => null]],
]);

it('keeps the normal exception constructor and reports unavailable database codes', function (): void {
    $previous = new RuntimeException('Original failure.');
    $exception = new AuditWriteException('Operator message.', 42, $previous);

    expect($exception->getMessage())->toBe('Operator message.')
        ->and($exception->getCode())->toBe(42)
        ->and($exception->getPrevious())->toBe($previous)
        ->and($exception->context())->toBe(['sql_state' => null, 'driver_error_code' => null]);
});

it('lets the transaction of the caller try again after a deadlock on the audit insert', function (string $driverMessage, bool $isNested): void {
    config()->set('activitylog.buffer.enabled', false);
    $failures = 0;
    DB::connection()->beforeExecuting(function (string $sql, array $bindings) use ($driverMessage, &$failures): void {
        if ($failures === 0 && str_starts_with(strtolower($sql), 'insert into')) {
            $failures++;

            throw new QueryException('testing', $sql, $bindings, new PDOException($driverMessage));
        }
    });
    $runs = 0;

    DB::transaction(function () use ($isNested, &$runs): void {
        $runs++;
        $isNested ? DB::transaction(fn () => activity()->log('saved once')) : activity()->log('saved once');
    }, attempts: 2);

    expect($failures)->toBe(1)->and($runs)->toBe(2)
        ->and(DB::table('activity_log')->pluck('description')->all())->toBe(['saved once']);
})->with([
    'MySQL deadlock' => ['SQLSTATE[40001]: Serialization failure: 1213 Deadlock found when trying to get lock; try restarting transaction'],
    'MySQL lock wait' => ['SQLSTATE[HY000]: General error: 1205 Lock wait timeout exceeded; try restarting transaction'],
    'PostgreSQL deadlock' => ['SQLSTATE[40P01]: Deadlock detected: 7 ERROR:  deadlock detected'],
    'SQLite busy' => ['SQLSTATE[HY000]: General error: 5 database is locked'],
])->with(['one transaction' => false, 'nested transactions' => true]);

it('does not try again after another failure of the audit insert', function (): void {
    config()->set('activitylog.buffer.enabled', false);
    $runs = 0;
    DB::connection()->beforeExecuting(function (string $sql, array $bindings): void {
        if (str_starts_with(strtolower($sql), 'insert into')) {
            throw new QueryException('testing', $sql, $bindings, new PDOException('SQLSTATE[22001]: Data too long'));
        }
    });

    $change = function () use (&$runs): void {
        $runs++;
        activity()->log('never saved');
    };

    expect(fn () => DB::transaction($change, attempts: 3))->toThrow(AuditWriteException::class, 'The audit log could not write its database row.')
        ->and($runs)->toBe(1);
});
