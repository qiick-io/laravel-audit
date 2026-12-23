<?php

declare(strict_types=1);

namespace Qiick\Audit\Services;

use Closure;
use Illuminate\Database\Connection;
use Illuminate\Database\MySqlConnection;
use Illuminate\Database\PostgresConnection;

/**
 * Runs several reads against one state of the database. Erasure and context
 * expiry commit a row and its proof together, so a reader that sees only one
 * of the two would report tampering.
 *
 * @internal
 */
final class AuditSnapshotService
{
    private const string REPEATABLE_READ = 'set transaction isolation level repeatable read';

    /**
     * @template TResult
     *
     * @param  Closure(): TResult  $read
     * @return TResult
     */
    public static function read(Connection $connection, Closure $read): mixed
    {
        // Only the caller can choose the isolation of a transaction it opened.
        $isOutermost = $connection->transactionLevel() === 0;

        // MySQL sets the level for the next transaction, PostgreSQL for the current one. SQLite always has it.
        if ($isOutermost && $connection instanceof MySqlConnection) {
            $connection->statement(self::REPEATABLE_READ);
        }

        return $connection->transaction(function () use ($connection, $isOutermost, $read): mixed {
            if ($isOutermost && $connection instanceof PostgresConnection) {
                $connection->statement(self::REPEATABLE_READ);
            }

            return $read();
        });
    }
}
