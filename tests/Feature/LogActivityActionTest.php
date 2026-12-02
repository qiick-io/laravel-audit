<?php

declare(strict_types=1);

use Illuminate\Foundation\Testing\DatabaseMigrations;
use Qiick\Audit\Actions\LogActivityAction;
use Qiick\Audit\Models\Activity;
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
        ->and($activity->schema_version)->toBe(1)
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

    expect(Activity::query()->sole()->schema_version)->toBe(1);
});

it('replaces a public_id the caller set', function (): void {
    config()->set('activitylog.buffer.enabled', false);

    activity()->tap(function (Activity $activity): void {
        $activity->public_id = '0193a3b0-7c1d-7000-8000-00000000beef';
    })->log('forged id');

    expect(Activity::query()->sole()->public_id)->not->toBe('0193a3b0-7c1d-7000-8000-00000000beef');
});

it('clears the reserved columns a caller set through tap() (issue #34)', function (bool $isBuffered): void {
    config()->set('activitylog.buffer.enabled', $isBuffered);

    activity()->tap(function (Activity $activity): void {
        $activity->trace_id = str_repeat('f', 32);
        $activity->content_hash = str_repeat('a', 64);
        $activity->previous_hash = str_repeat('b', 64);
        $activity->chain_key = 'forged-chain';
        $activity->personal_digest = 'sha256:v1:'.str_repeat('c', 64);
        $activity->personal_salt = str_repeat('d', 32);
        $activity->batch_uuid = '0193a3b0-7c1d-7000-8000-00000000babe';
        // A row is never born under legal hold: a hold would keep it from erasure.
        $activity->retain_until = '2099-01-01 00:00:00';
    })->log('forged reserved columns');

    app(ActivityBuffer::class)->flush();

    expect(Activity::query()->sole()->only(['trace_id', 'content_hash', 'previous_hash', 'chain_key', 'personal_digest', 'personal_salt', 'batch_uuid', 'retain_until']))
        ->toBe(['trace_id' => null, 'content_hash' => null, 'previous_hash' => null, 'chain_key' => null, 'personal_digest' => null, 'personal_salt' => null, 'batch_uuid' => null, 'retain_until' => null]);
})->with(['stored directly' => false, 'buffered' => true]);
