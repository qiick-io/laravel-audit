<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Foundation\Testing\DatabaseMigrations;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Tests\Support\CreatesKeyedRecordTables;
use Qiick\Audit\Tests\Support\Models\ActiveIntegerRecord;
use Qiick\Audit\Tests\Support\Models\IntegerKeyedRecord;
use Qiick\Audit\Tests\Support\Models\ProductActivity;

/*
 * A11 for the causer side: activitiesAsCauser() on a bigint-keyed model
 * works on PostgreSQL (Spatie's morphMany fails there), lazily and eagerly,
 * and only for the model's own morph type. Runs on all four engines in CI.
 */

uses(DatabaseMigrations::class);

beforeEach(function (): void {
    CreatesKeyedRecordTables::create();
});

it('reads the activity a model caused (A11)', function (): void {
    $causer = ActiveIntegerRecord::query()->create(['name' => 'causer']);
    $other = ActiveIntegerRecord::query()->create(['name' => 'other']);

    activity()->causedBy($causer)->log('first');
    activity()->causedBy($causer)->log('second');
    activity()->causedBy($other)->log('theirs');

    expect($causer->activitiesAsCauser()->orderBy('id')->pluck('description')->all())->toBe(['first', 'second']);
});

it('eager-loads only the rows of the causer\'s own morph type (A11)', function (): void {
    $causer = ActiveIntegerRecord::query()->create(['name' => 'causer']);

    activity()->causedBy($causer)->log('mine');
    activity()->causedBy(IntegerKeyedRecord::query()->findOrFail($causer->getKey()))->log('other type, same id');

    $loaded = ActiveIntegerRecord::query()->with('activitiesAsCauser')->sole();

    expect($loaded->activitiesAsCauser->pluck('description')->all())->toBe(['mine']);
});

it('reads the activity about a HasActivityTrait model through activities()', function (): void {
    $record = ActiveIntegerRecord::query()->create(['name' => 'first']);
    $record->update(['name' => 'second']);

    expect($record->activities()->orderBy('id')->pluck('event')->all())->toBe(['created', 'updated']);
});

it('filters and counts audit relations by the exact string form of a bigint key (A11)', function (): void {
    $matched = ActiveIntegerRecord::query()->create(['name' => 'matched']);
    $paddedOnly = ActiveIntegerRecord::query()->create(['name' => 'padded only']);

    activity()->causedBy($matched)->log('exact');
    activity()->causedBy($paddedOnly)->log('padded');
    activity()->causedBy(IntegerKeyedRecord::query()->findOrFail($paddedOnly->getKey()))->log('other morph');
    Activity::query()->where('description', 'padded')->update(['causer_id' => '0'.$paddedOnly->getKey()]);

    $result = ActiveIntegerRecord::query()
        ->whereHas('activitiesAsCauser')
        ->withCount(['activitiesAsCauser', 'activities'])
        ->get()
        ->sole();

    expect($result->is($matched))->toBeTrue()
        ->and($result->getAttribute('activities_as_causer_count'))->toBe(1)
        ->and($result->getAttribute('activities_count'))->toBe(1);
});

it('keeps the audit row and its related audit rows distinct in a self relation', function (): void {
    config()->set('activitylog.activity_model', ProductActivity::class);

    $parent = activity()->log('parent audit');
    activity()->log('other audit');
    activity()->causedBy($parent)->log('child audit');

    $result = ProductActivity::query()
        ->whereHas('activitiesAsCauser', fn (Builder $query) => $query->where($query->qualifyColumn('description'), 'child audit'))
        ->withCount('activitiesAsCauser')
        ->sole();

    expect($result->is($parent))->toBeTrue()
        ->and($result->getAttribute('activities_as_causer_count'))->toBe(1);
});
