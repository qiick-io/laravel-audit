<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Generator;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\Query\Builder;
use InvalidArgumentException;
use Qiick\Audit\Anonymisation\AuditRowBytesExpression;
use Qiick\Audit\Models\Activity;
use stdClass;

/**
 * Splits a scan into pages bounded by row count and by stored bytes. Entries
 * have no maximum size, so a page bounded by count alone can exceed PHP's
 * memory limit.
 *
 * @internal
 */
final class ActivityPageService
{
    /**
     * The limits are methods because the mutation gate can only prove executed lines.
     *
     * @return positive-int
     */
    public static function maxRows(): int
    {
        if (! app()->bound(self::maxRowsBinding())) {
            return 1000;
        }

        $maxRows = app(self::maxRowsBinding());

        if (! is_int($maxRows) || $maxRows < 1) {
            throw new InvalidArgumentException('A page holds at least one row.');
        }

        return $maxRows;
    }

    /**
     * Container key for the test-only page size. A method keeps the key on an
     * executed line, which the mutation gate can score.
     */
    private static function maxRowsBinding(): string
    {
        return self::class.'.maxRows';
    }

    /**
     * Lets a focused test force several pages without inserting a thousand rows.
     * Production never calls this; the default stays 1,000.
     *
     * @internal
     *
     * @param  positive-int|null  $maxRows
     */
    public static function overrideMaxRowsForTests(?int $maxRows): void
    {
        if ($maxRows !== null && $maxRows < 1) {
            throw new InvalidArgumentException('A page holds at least one row.');
        }

        if ($maxRows === null) {
            app()->forgetInstance(self::maxRowsBinding());

            return;
        }

        app()->instance(self::maxRowsBinding(), $maxRows);
    }

    public static function maxBytes(): int
    {
        return 8 * 1024 * 1024;
    }

    /**
     * The keys read by one sorted statement. On MySQL that statement reads every
     * remaining match (see withoutJsonInSort()), so one per page would make a
     * scan of a long history quadratic.
     *
     * @return positive-int
     */
    public static function maxKeysPerScan(): int
    {
        return 50 * self::maxRows();
    }

    /**
     * The matching rows in ascending order of the key, while at most one page
     * is in memory. A lock on the query also covers the reads of keys and sizes.
     *
     * @param  list<string>  $sizedColumns  the columns that count towards the byte limit
     * @param  string  $key  a unique column the query selects
     * @param  bool  $hasJsonFilter  whether a condition of the query reads a JSON column
     * @return Generator<int, stdClass>
     */
    public static function rows(Builder $query, array $sizedColumns, string $key = 'id', bool $hasJsonFilter = false): Generator
    {
        foreach (self::idPages($query, $sizedColumns, $key, $hasJsonFilter) as $pageKeys) {
            // Sorted here, because MySQL cannot sort large JSON: see withoutJsonInSort().
            foreach ((clone $query)->whereIn($key, $pageKeys)->get()->sortBy($key) as $row) {
                yield $row;
            }
        }
    }

    /**
     * The keys of the matching rows in ascending order, one list per page. Only
     * keys and sizes are read here: the caller reads the rows of one page at a
     * time. A row larger than the byte limit gets a page of its own.
     *
     * @param  list<string>  $sizedColumns  the columns that count towards the byte limit
     * @param  string  $key  a unique column
     * @param  bool  $hasJsonFilter  whether a condition of the query reads a JSON column
     * @return Generator<int, non-empty-list<int|string>>
     */
    public static function idPages(Builder $query, array $sizedColumns, string $key = 'id', bool $hasJsonFilter = false): Generator
    {
        $pageKeys = [];
        $pageBytes = 0;
        $lastKey = null;

        do {
            $remaining = (clone $query)->select($key);

            if ($lastKey !== null) {
                $remaining->where($key, '>', $lastKey);
            }

            /** @var list<int|string> $keys */
            $keys = ($hasJsonFilter ? self::withoutJsonInSort($remaining) : $remaining)
                ->orderBy($key)->limit(self::maxKeysPerScan())->pluck($key)->all();

            foreach (array_chunk($keys, self::maxRows()) as $sizedKeys) {
                $sizes = (clone $query)->whereIn($key, $sizedKeys)->select($key)->addSelect(new AuditRowBytesExpression($sizedColumns))->get();

                foreach ($sizes->sortBy($key) as $row) {
                    /** @var object{row_bytes: int} $row */
                    if ($pageKeys !== [] && (count($pageKeys) === self::maxRows() || $pageBytes + $row->row_bytes > self::maxBytes())) {
                        yield $pageKeys;

                        $pageKeys = [];
                        $pageBytes = 0;
                    }

                    /** @var int|string $rowKey */
                    $rowKey = $row->{$key};
                    $pageKeys[] = $rowKey;
                    $pageBytes += $row->row_bytes;
                }
            }

            $lastKey = end($keys);
        } while (count($keys) === self::maxKeysPerScan());

        if ($pageKeys !== []) {
            yield $pageKeys;
        }
    }

    /**
     * Distinct values of one column, in the engine's ORDER BY order, one page
     * at a time. Null sorts first on SQLite, MySQL and MariaDB, and last on
     * PostgreSQL. lazyById cannot walk a nullable column.
     *
     * @return Generator<int, non-empty-list<string|null>>
     */
    public static function distinctPages(Builder $query, string $column): Generator
    {
        $pageSize = self::maxRows();
        $nullsLast = Activity::newConfiguredModel()->getConnection()->getDriverName() === 'pgsql';
        $hasNull = (clone $query)->whereNull($column)->exists();

        if ($hasNull && ! $nullsLast) {
            yield [null];
        }

        $lastValue = null;
        $hasLastValue = false;

        do {
            $page = (clone $query)->whereNotNull($column)->select($column)->distinct()->orderBy($column)->limit($pageSize);

            if ($hasLastValue) {
                $page->where($column, '>', $lastValue);
            }

            $values = [];

            foreach ($page->pluck($column) as $value) {
                if (! is_string($value)) {
                    throw new InvalidArgumentException('A distinct page value must be a string.');
                }

                $values[] = $value;
            }

            if ($values !== []) {
                yield $values;
                $lastValue = $values[array_key_last($values)];
                $hasLastValue = true;
            }
        } while (count($values) === $pageSize);

        if ($hasNull && $nullsLast) {
            yield [null];
        }
    }

    /**
     * The selected columns of a query that filters on a JSON column, ready to
     * be sorted. A MySQL sort carries every JSON column the query reads, also
     * in a condition, and fails with "Out of sort memory" when one entry is
     * larger than the sort buffer (256 KiB by default). A derived table leaves
     * them out, and its limit keeps MySQL from merging it into the query.
     */
    public static function withoutJsonInSort(Builder $query): Builder
    {
        if (! $query->getConnection() instanceof MySqlConnection) {
            return $query;
        }

        $sortable = $query->newQuery()->fromSub($query->limit(PHP_INT_MAX), 'entries');
        $sortable->useWritePdo = $query->useWritePdo;

        return $sortable;
    }
}
