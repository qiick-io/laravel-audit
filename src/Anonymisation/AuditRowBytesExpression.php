<?php

declare(strict_types=1);

namespace Qiick\Audit\Anonymisation;

use Illuminate\Contracts\Database\Query\Expression;
use Illuminate\Database\Grammar;
use Illuminate\Database\Query\Grammars\PostgresGrammar;
use Illuminate\Database\Query\Grammars\SQLiteGrammar;

/**
 * Selects the stored bytes of the given columns together as `row_bytes`.
 *
 * @internal
 */
final readonly class AuditRowBytesExpression implements Expression
{
    /** @param list<string> $columns */
    public function __construct(private array $columns) {}

    public function getValue(Grammar $grammar): string
    {
        $sizes = array_map(function (string $column) use ($grammar): string {
            $column = $grammar->wrap($column);

            // length() counts characters on SQLite and PostgreSQL, and PostgreSQL has none for json.
            return 'coalesce('.match (true) {
                $grammar instanceof PostgresGrammar => "octet_length({$column}::text)",
                $grammar instanceof SQLiteGrammar => "length(cast({$column} as blob))",
                default => "length({$column})",
            }.', 0)';
        }, $this->columns);

        return implode(' + ', $sizes).' as row_bytes';
    }
}
