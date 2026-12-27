<?php

declare(strict_types=1);

namespace Qiick\Audit\Models;

use Carbon\CarbonImmutable;
use Carbon\CarbonInterface;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\MorphTo;
use Illuminate\Database\Eloquent\SoftDeletingScope;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Str;
use InvalidArgumentException;
use LogicException;
use Qiick\Audit\Actions\LogActivityAction;
use Qiick\Audit\Services\AuditConfigService;
use Qiick\Audit\Services\SecretAttributeFloorService;
use Spatie\Activitylog\Models\Activity as SpatieActivity;

/**
 * An audit row of the shared activity_log table.
 *
 * Extends Spatie's model, so Spatie's logger, relations and scopes keep
 * working. The bigint `id` stays internal; `public_id` (UUID v7, RFC 9562) is
 * the id resources and exports expose; serialisation hides `id` and writes
 * timestamps as RFC 3339 UTC (`2026-11-24T10:30:15.000000Z`). Products may extend this class and
 * must keep extending it.
 *
 * The morph relations and scopes read their id columns from `audit.columns`
 * (externa 1.x points them at `subject_ref` / `causer_ref`), and
 * the scopes bind ids as strings: the columns are string(64), and an integer
 * binding makes PostgreSQL refuse `varchar = integer` and MySQL compare the
 * column as a number (`'01' = 1`).
 *
 * Eloquent inserts (`create()`, `save()`, `saveQuietly()`) run the package
 * write path, so they cannot skip the secret floor or server attribution.
 *
 * @property string $public_id
 * @property string|null $organisation_id
 * @property int $schema_version
 * @property string|null $request_id
 * @property string|null $trace_id
 * @property string|null $content_hash Hash chain link, written by audit:seal.
 * @property string|null $previous_hash Hash chain link, written by audit:seal.
 * @property int|null $chain_position Position assigned at sealing, within the row’s chain.
 * @property string|null $chain_key The chain the row belongs to: its organisation, null = the instance.
 * @property string|null $personal_digest Digest of the personal columns, written by audit:seal.
 * @property string|null $personal_salt Salt of personal_digest; erasure deletes it.
 * @property string|null $actor_principal_public_id The principal that acted, from the actor resolver.
 * @property string|null $owner_principal_public_id The principal the actor acts for, from the actor resolver.
 * @property string|null $retain_until Legal hold (UTC): prune and erasure leave the row alone until then.
 * @property string|null $batch_uuid Reserved for batches; null in 0.x.
 * @property CarbonImmutable|null $anonymised_at
 *
 * @api
 */
class Activity extends SpatieActivity
{
    use HasUuids;

    /** The morph id columns are string(64); ids longer than that cannot be stored. */
    public const int MORPH_ID_LENGTH = 64;

    /**
     * The row format this package writes. Formats 0 and 1 predate the
     * indexed UUID lookups and remain readable for historical imports.
     */
    public static function currentSchemaVersion(): int
    {
        return 2;
    }

    /**
     * The bigint stays internal and serialised rows use public_id.
     * The personal salt stays private so erasure can destroy it.
     * These attributes remain hidden even after makeVisible().
     *
     * @return array<string>
     */
    public function getHidden(): array
    {
        return [...parent::getHidden(), 'id', 'chain_partition', 'subject_morph_uuid', 'causer_morph_uuid', 'api_key_id', 'api_key_created_by', 'is_erasure_record', 'personal_salt', 'retention_digest'];
    }

    /**
     * Native PHP serialization uses Eloquent's state, including original and
     * changed attributes. Keep the seal salt out of every attribute snapshot
     * while leaving the live model intact.
     *
     * @return array<array-key, mixed>
     */
    public function __serialize()
    {
        $propertyNames = $this->__sleep();
        $serialized = array_filter(get_mangled_object_vars($this), static function (string|int $property) use ($propertyNames): bool {
            $unqualifiedName = is_string($property) ? strrchr($property, "\0") : false;

            return in_array($property, $propertyNames, true)
                || ($unqualifiedName !== false && in_array(substr($unqualifiedName, 1), $propertyNames, true));
        }, ARRAY_FILTER_USE_KEY);

        foreach (['attributes', 'original', 'changes', 'previous'] as $property) {
            $snapshot = "\0*\0".$property;

            if (is_array($serialized[$snapshot] ?? null)) {
                $serialized[$snapshot] = array_diff_key($serialized[$snapshot], array_flip(['personal_salt', 'retention_digest']));
            }
        }

        return $serialized;
    }

    /**
     * A replica starts without a seal or generated partition. Derive its
     * chain from the retained organisation so it stays in the same scope.
     *
     * @param  array<array-key, string>|null  $except
     * @return static
     */
    public function replicate(?array $except = null)
    {
        $except ??= [];
        $replica = parent::replicate([...$except, ...self::reservedColumns(), 'chain_partition', 'is_erasure_record']);

        if ($replica->organisation_id !== null && ! in_array('chain_key', $except, true)) {
            $replica->chain_key = $replica->organisation_id;
        }

        return $replica;
    }

    /**
     * The package's columns are written by the package (the logging action,
     * the attributor, the anonymiser), never by mass assignment, even inside
     * Model::unguarded().
     *
     * @param  string  $key
     */
    public function isFillable($key): bool
    {
        return ! in_array($key, self::packageColumns(), true) && parent::isFillable($key);
    }

    /**
     * The collection casts encode JSON as soon as the attribute is set, so
     * malformed UTF-8 in a property would throw before the write path runs
     * and the event would be lost.
     *
     * @param  string  $key
     */
    public function setAttribute($key, $value)
    {
        if ($key === 'properties' || $key === 'attribute_changes') {
            $value = SecretAttributeFloorService::storedJsonValue($value);
        }

        return parent::setAttribute($key, $value);
    }

    /**
     * Every Eloquent insert goes through the package write path, including
     * `Activity::create()` and `saveQuietly()`. Query-builder inserts stay
     * outside the model.
     *
     * @param  Builder<static>  $query
     */
    protected function performInsert(Builder $query): bool
    {
        $logActivityActionClass = config('activitylog.actions.log_activity');

        $logActivityAction = is_string($logActivityActionClass) ? app($logActivityActionClass) : null;

        if (! $logActivityAction instanceof LogActivityAction) {
            throw new LogicException('activitylog.actions.log_activity must extend '.LogActivityAction::class.'.');
        }

        $logActivityAction->prepareForWrite($this);

        return parent::performInsert($query);
    }

    /**
     * An audit row is written once. The refusal sits where Eloquent writes
     * an update or a delete, so it holds with or without model events
     * (saveQuietly(), deleteQuietly(), Model::withoutEvents()). Only the
     * anonymiser and the retention purge change rows, through the query
     * builder, which is outside the model: product code that runs
     * Activity::query()->update() or ->delete() is not stopped here.
     *
     * @param  Builder<static>  $query
     */
    protected function performUpdate(Builder $query): bool
    {
        self::refuseChange();
    }

    protected function performDeleteOnModel(): void
    {
        self::refuseChange();
    }

    /**
     * Eloquent sends increment() and decrement() straight to the query builder.
     *
     * @param  string  $column
     * @param  float|int  $amount
     * @param  array<string, mixed>  $extra
     * @param  string  $method
     */
    protected function incrementOrDecrement($column, $amount, $extra, $method): never
    {
        self::refuseChange();
    }

    /**
     * @param  array<string, float|int>  $columns
     * @param  array<string, mixed>  $extra
     */
    protected function incrementOrDecrementEach(array $columns, array $extra, string $method): never
    {
        self::refuseChange();
    }

    private static function refuseChange(): never
    {
        throw new LogicException('Activity rows are written once: only the anonymiser and the retention purge change them.');
    }

    /**
     * @return list<string>
     */
    private static function packageColumns(): array
    {
        return [
            'id', 'public_id', 'organisation_id', 'schema_version', 'request_id', 'anonymised_at',
            'actor_principal_public_id', 'owner_principal_public_id', 'retain_until', 'chain_partition',
            'subject_morph_uuid', 'causer_morph_uuid', 'api_key_id', 'api_key_created_by', 'is_erasure_record',
            ...self::reservedColumns(),
        ];
    }

    /**
     * Columns no caller writes: trace_id and batch_uuid are reserved for
     * features after 1.0 (issue #34), and the chain columns are filled by
     * audit:seal, never at write time. LogActivityAction clears them all
     * (and then stamps chain_key from the organisation).
     *
     * @internal
     *
     * @return list<string>
     */
    public static function reservedColumns(): array
    {
        return ['trace_id', 'content_hash', 'previous_hash', 'chain_key', 'chain_position', 'previous_created_at', 'personal_digest', 'personal_salt', 'retention_digest', 'batch_uuid'];
    }

    /**
     * Only public_id is generated: the primary key stays an auto-increment.
     *
     * @return list<string>
     */
    public function uniqueIds(): array
    {
        return ['public_id'];
    }

    public function newUniqueId(): string
    {
        return (string) Str::uuid7();
    }

    /** Keep the database primary key out of generated activity URLs. */
    public function getRouteKeyName(): string
    {
        return 'public_id';
    }

    /**
     * @return MorphTo<Model, $this>
     */
    public function subject(): MorphTo
    {
        $relation = $this->morphTo('subject', 'subject_type', self::idColumn('subject_id'));

        if (config('activitylog.include_soft_deleted_subjects') === true) {
            return $relation->withoutGlobalScope(SoftDeletingScope::class);
        }

        return $relation;
    }

    /**
     * @return MorphTo<Model, $this>
     */
    public function causer(): MorphTo
    {
        return $this->morphTo('causer', 'causer_type', self::idColumn('causer_id'));
    }

    /**
     * @param  Builder<static>  $query
     * @return Builder<static>
     */
    public function scopeCausedBy(Builder $query, Model $causer): Builder
    {
        return $query
            ->where('causer_type', $causer->getMorphClass())
            ->where(self::idColumn('causer_id'), self::stringKey($causer));
    }

    /**
     * @param  Builder<static>  $query
     * @return Builder<static>
     */
    public function scopeForSubject(Builder $query, Model $subject): Builder
    {
        return $query
            ->where('subject_type', $subject->getMorphClass())
            ->where(self::idColumn('subject_id'), self::stringKey($subject));
    }

    /**
     * Rows of one organisation (A5). Rows without an organisation never match:
     * only the instance super-admin sees them, through an unscoped query the
     * product guards.
     *
     * @param  Builder<static>  $query
     * @return Builder<static>
     */
    public function scopeForOrganisation(Builder $query, string $organisationId): Builder
    {
        if (! Str::isUuid($organisationId)) {
            throw new InvalidArgumentException('organisation_id must be a UUID.');
        }

        return $query->where('organisation_id', strtolower($organisationId));
    }

    /**
     * A new instance of `activitylog.activity_model`, which must be this class
     * or extend it: every guarantee of the package (public_id, string-safe
     * scopes, configured columns) lives here.
     */
    public static function newConfiguredModel(): self
    {
        $modelClass = config('activitylog.activity_model');

        if (! is_string($modelClass) || ! is_a($modelClass, self::class, true)) {
            throw new LogicException('activitylog.activity_model must extend '.self::class.'.');
        }

        return new $modelClass;
    }

    /**
     * The configured id column of a morph.
     *
     * @param  'subject_id'|'causer_id'  $defaultColumn
     */
    public static function idColumn(string $defaultColumn): string
    {
        return AuditConfigService::morphIdColumn(config(), $defaultColumn);
    }

    private static function stringKey(Model $model): string
    {
        $key = $model->getKey();

        if (! is_int($key) && ! is_string($key)) {
            throw new InvalidArgumentException('An activity morph needs a model with an integer or string key.');
        }

        return (string) $key;
    }

    /**
     * Canonical UUID for an indexed erasure lookup. The original morph key stays case-exact.
     *
     * @internal
     */
    public static function lookupUuid(mixed $value): ?string
    {
        return is_string($value) && Str::isUuid($value) ? strtolower($value) : null;
    }

    /** Laravel also uses this clock when an audit row is created through Eloquent. */
    public function freshTimestamp(): CarbonInterface
    {
        return Date::now('UTC');
    }

    /** Interpret timezone-free database dates as UTC, regardless of the application timezone. */
    protected function asDateTime(mixed $value): CarbonInterface
    {
        if (is_string($value) && ! is_numeric($value)) {
            try {
                $date = Date::createFromFormat($this->getDateFormat(), $value, 'UTC');
            } catch (InvalidArgumentException) {
                $date = false;
            }

            return ($date ?: Date::parse($value, 'UTC'))->utc();
        }

        return parent::asDateTime($value)->utc();
    }

    /**
     * @return array<string, \Stringable|string>
     */
    protected function casts(): array
    {
        return [
            ...parent::casts(),
            'anonymised_at' => 'immutable_datetime',
        ];
    }
}
