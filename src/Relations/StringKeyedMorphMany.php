<?php

declare(strict_types=1);

namespace Qiick\Audit\Relations;

use Illuminate\Contracts\Database\Query\Expression;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\MorphMany;
use Illuminate\Database\Grammar;
use Qiick\Audit\Models\Activity;

/**
 * A morphMany whose foreign key is a string column (activity_log's
 * string(64) morph ids) while the parent key may be an integer.
 *
 * Laravel binds an integer parent key as an integer and eager-loads integer
 * keys with whereIntegerInRaw, which PostgreSQL refuses against varchar
 * (`character varying = integer`, A11). This relation binds the parent key
 * and the eager keys as strings.
 *
 * @template TRelatedModel of Model
 * @template TDeclaringModel of Model
 *
 * @extends MorphMany<TRelatedModel, TDeclaringModel>
 *
 * @internal
 */
final class StringKeyedMorphMany extends MorphMany
{
    /**
     * The activity rows of a model as subject or as causer, on the
     * configured activity model, table and id column (audit.columns). The
     * rows follow the model's connection unless the activity model names its
     * own, as Laravel's relations do.
     *
     * @template TParent of Model
     *
     * @param  TParent  $parent
     * @param  'subject'|'causer'  $morphName
     * @return self<Activity, TParent>
     */
    public static function ofActivities(Model $parent, string $morphName): self
    {
        $activity = Activity::newConfiguredModel();

        if ($activity->getConnectionName() === null) {
            $activity->setConnection($parent->getConnectionName());
        }

        return new self(
            $activity->newQuery(),
            $parent,
            $activity->qualifyColumn("{$morphName}_type"),
            $activity->qualifyColumn(Activity::idColumn("{$morphName}_id")),
            $parent->getKeyName(),
        );
    }

    public function getParentKey(): ?string
    {
        return self::stringOrNull(parent::getParentKey());
    }

    /**
     * @param  array<int, TDeclaringModel>  $models
     */
    public function addEagerConstraints(array $models): void
    {
        $parentKeys = [];

        foreach ($models as $model) {
            $parentKey = self::stringOrNull($model->getAttribute($this->localKey));

            if ($parentKey !== null) {
                $parentKeys[] = $parentKey;
            }
        }

        $this->getRelationQuery()
            ->whereIn($this->foreignKey, $parentKeys)
            ->where($this->morphType, $this->morphClass);
    }

    /**
     * Existence and count queries compare two columns. Cast the parent key
     * so the comparison uses text and the indexed audit column stays usable.
     *
     * @param  Builder<TRelatedModel>  $query
     * @param  Builder<TDeclaringModel>  $parentQuery
     * @return Builder<TRelatedModel>
     */
    public function getRelationExistenceQuery(Builder $query, Builder $parentQuery, $columns = '*'): Builder
    {
        $textType = match ($query->getModel()->getConnection()->getDriverName()) {
            'mysql', 'mariadb' => 'char',
            'sqlsrv' => 'varchar(max)',
            default => 'text',
        };
        $parentKey = new readonly class($this->getQualifiedParentKeyName(), $textType) implements Expression
        {
            public function __construct(private string $column, private string $textType) {}

            public function getValue(Grammar $grammar): string
            {
                $column = $grammar->wrap($this->column);

                return "cast({$column} as {$this->textType})";
            }
        };

        if ($query->getQuery()->from === $parentQuery->getQuery()->from) {
            $table = $query->getModel()->getTable();
            $alias = $this->getRelationCountHash();
            $query->setModel($query->getModel()->setTable($alias))->from($table, $alias);
        }

        return $query->select($columns)
            ->whereColumn($parentKey, '=', $query->qualifyColumn($this->getForeignKeyName()))
            ->where($query->qualifyColumn($this->getMorphType()), $this->morphClass);
    }

    private static function stringOrNull(mixed $key): ?string
    {
        if (is_int($key) || is_string($key)) {
            return (string) $key;
        }

        return null;
    }
}
