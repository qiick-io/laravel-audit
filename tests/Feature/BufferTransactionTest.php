<?php

declare(strict_types=1);

use Illuminate\Database\DeadlockException;
use Illuminate\Database\QueryException;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Illuminate\Support\Facades\DB;
use Qiick\Audit\Exceptions\AuditWriteException;
use Spatie\Activitylog\Support\ActivityBuffer;

/*
 * Buffered entries follow the transaction they were logged in, as direct entries do: rolled back
 * with it, and written once when the transaction is tried again.
 */

uses(DatabaseMigrations::class);

beforeEach(function (): void {
    config()->set('activitylog.buffer.enabled', true);
});

function flushBuffer(): void
{
    app(ActivityBuffer::class)->flush();
}

/** @return list<string> */
function storedDescriptions(): array
{
    return DB::table('activity_log')->orderBy('id')->pluck('description')->all();
}

/** The next insert fails once, with the message of the driver. */
function failNextInsert(string $driverMessage): void
{
    $hasFailed = false;
    DB::connection()->beforeExecuting(function (string $sql, array $bindings) use ($driverMessage, &$hasFailed): void {
        if (! $hasFailed && str_starts_with(strtolower($sql), 'insert into')) {
            $hasFailed = true;

            throw new QueryException('testing', $sql, $bindings, new PDOException($driverMessage));
        }
    });
}

dataset('retryable errors', [
    'MySQL deadlock' => ['SQLSTATE[40001]: Serialization failure: 1213 Deadlock found when trying to get lock; try restarting transaction'],
    'PostgreSQL deadlock' => ['SQLSTATE[40P01]: Deadlock detected: 7 ERROR:  deadlock detected'],
    'SQLite busy' => ['SQLSTATE[HY000]: General error: 5 database is locked'],
]);

it('writes each entry once when the flush meets a deadlock and the caller tries again', function (string $driverMessage): void {
    activity()->log('before');
    failNextInsert($driverMessage);

    DB::transaction(function (): void {
        activity()->log('inside');
        flushBuffer();
    }, attempts: 2);
    flushBuffer();

    expect(storedDescriptions())->toBe(['before', 'inside']);
})->with('retryable errors');

it('keeps SQL and bindings out of the exception of a flush inside a transaction', function (string $driverMessage): void {
    failNextInsert($driverMessage);
    $flush = fn () => DB::transaction(function (): void {
        activity()->log('private description');
        flushBuffer();
    });

    try {
        $flush();
        test()->fail('The failure was swallowed.');
    } catch (AuditWriteException $exception) {
        expect($exception->getPrevious())->toBeNull()
            ->and((string) $exception)->not->toContain('private description', 'insert into', 'SQLSTATE');
    }
})->with('retryable errors');

it('keeps the database codes of a deadlock that Laravel wrapped, and of an error it did not', function (PDOException $exception, array $expectedContext): void {
    expect(AuditWriteException::fromDatabaseException($exception)->context())->toBe($expectedContext);
})->with(function (): array {
    $driverError = new PDOException('driver');
    $driverError->errorInfo = ['40001', 1213, 'private detail'];
    $codes = ['sql_state' => '40001', 'driver_error_code' => 1213];

    return [
        'wrapped' => [new DeadlockException('driver', 0, new QueryException('testing', 'insert', [], $driverError)), $codes],
        'not wrapped' => [$driverError, $codes],
        'without a cause' => [new DeadlockException('driver'), ['sql_state' => null, 'driver_error_code' => null]],
    ];
});

it('drops the entries of a transaction that rolls back, and only those', function (): void {
    activity()->log('before');

    DB::beginTransaction();
    activity()->log('kept');
    DB::beginTransaction();
    activity()->log('rolled back');
    DB::transaction(fn () => activity()->log('rolled back with its parent'));
    DB::rollBack();
    DB::commit();

    expect(app(ActivityBuffer::class)->count())->toBe(2);
    flushBuffer();
    expect(storedDescriptions())->toBe(['before', 'kept'])->and(app(ActivityBuffer::class)->hasPending())->toBeFalse();
});

it('writes an earlier entry again when the transaction that flushed it rolls back', function (bool $isNested): void {
    activity()->log('before');

    if ($isNested) {
        DB::beginTransaction();
    }

    DB::beginTransaction();
    activity()->log('inside');
    flushBuffer();
    DB::rollBack();

    if ($isNested) {
        DB::rollBack();
    }

    expect(storedDescriptions())->toBe([])->and(app(ActivityBuffer::class)->count())->toBe(1);
    flushBuffer();
    expect(storedDescriptions())->toBe(['before']);
})->with(['one transaction' => false, 'nested transactions' => true]);

it('writes entries in the order they were logged after a flush rolled back', function (): void {
    activity()->log('first');
    activity()->log('second');
    DB::beginTransaction();
    flushBuffer();
    activity()->log('rolled back');
    DB::rollBack();
    activity()->log('third');
    flushBuffer();

    expect(storedDescriptions())->toBe(['first', 'second', 'third']);
});

it('writes nothing twice from a flush in a callback after the commit', function (): void {
    DB::transaction(function (): void {
        DB::afterCommit(fn () => flushBuffer());
        activity()->log('inside');
        flushBuffer();
        activity()->log('after the flush');
    });
    flushBuffer();

    expect(storedDescriptions())->toBe(['inside', 'after the flush']);
});

it('keeps the entry when only a transaction of another connection rolls back', function (): void {
    config()->set('database.connections.business', ['driver' => 'sqlite', 'database' => ':memory:']);

    DB::connection('business')->beginTransaction();
    activity()->log('attempt');
    DB::connection('business')->rollBack();
    flushBuffer();

    expect(storedDescriptions())->toBe(['attempt']);
});
