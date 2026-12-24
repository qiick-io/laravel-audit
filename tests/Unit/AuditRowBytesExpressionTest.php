<?php

declare(strict_types=1);

use Illuminate\Database\Query\Grammars\MySqlGrammar;
use Illuminate\Database\Query\Grammars\PostgresGrammar;
use Illuminate\Database\Query\Grammars\SQLiteGrammar;
use Illuminate\Support\Facades\DB;
use Qiick\Audit\Anonymisation\AuditRowBytesExpression;

it('counts stored bytes, not characters, on every engine', function (string $grammar, string $expected): void {
    expect((new AuditRowBytesExpression(['description', 'properties']))->getValue(new $grammar(DB::connection())))->toBe($expected);
})->with([
    'MySQL' => [MySqlGrammar::class, 'coalesce(length(`description`), 0) + coalesce(length(`properties`), 0) as row_bytes'],
    'PostgreSQL' => [PostgresGrammar::class, 'coalesce(octet_length("description"::text), 0) + coalesce(octet_length("properties"::text), 0) as row_bytes'],
    'SQLite' => [SQLiteGrammar::class, 'coalesce(length(cast("description" as blob)), 0) + coalesce(length(cast("properties" as blob)), 0) as row_bytes'],
]);
