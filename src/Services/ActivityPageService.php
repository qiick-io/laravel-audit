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
    public const int MAX_ROWS = 1000;

    public const int MAX_BYTES = 8 * 1024 * 1024;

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

        foreach ($sizes->lazyById(self::MAX_ROWS) as $row) {
            /** @var object{id: int|string, row_bytes: int|string} $row */
            $rowBytes = (int) $row->row_bytes;

            if ($ids !== [] && (count($ids) === self::MAX_ROWS || $pageBytes + $rowBytes > self::MAX_BYTES)) {
                yield $ids;

                $ids = [];
                $pageBytes = 0;
            }

            $ids[] = $row->id;
            $pageBytes += $rowBytes;
        }

        if ($ids !== []) {
            yield $ids;
        }
    }
}
