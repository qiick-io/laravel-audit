<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Generator;
use Illuminate\Database\Query\Builder;
use Qiick\Audit\Anonymisation\AuditRowBytesExpression;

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
        return 1000;
    }

    public static function maxBytes(): int
    {
        return 8 * 1024 * 1024;
    }

    /**
     * The ids of the matching rows in ascending order, one list per page. Only
     * ids and sizes are read here, unlocked: the caller reads the rows of one
     * page at a time. A row larger than the byte limit gets a page of its own.
     *
     * @param  list<string>  $sizedColumns  the columns that count towards the byte limit
     * @return Generator<int, non-empty-list<int|string>>
     */
    public static function idPages(Builder $query, array $sizedColumns): Generator
    {
        $sizes = (clone $query)->select('id')->addSelect(new AuditRowBytesExpression($sizedColumns));
        $ids = [];
        $pageBytes = 0;

        foreach ($sizes->lazyById(self::maxRows()) as $row) {
            /** @var object{id: int|string, row_bytes: int} $row */
            if ($ids !== [] && (count($ids) === self::maxRows() || $pageBytes + $row->row_bytes > self::maxBytes())) {
                yield $ids;

                $ids = [];
                $pageBytes = 0;
            }

            $ids[] = $row->id;
            $pageBytes += $row->row_bytes;
        }

        if ($ids !== []) {
            yield $ids;
        }
    }
}
