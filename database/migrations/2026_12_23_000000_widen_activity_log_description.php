<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\Schema;

/**
 * MySQL TEXT stops at 65,535 bytes. Descriptions longer than that are stored
 * on PostgreSQL and SQLite, so the write path must not lose them on MySQL.
 * The create migration is frozen; this widens the column in place.
 */
return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasTable('activity_log') || ! Schema::hasColumn('activity_log', 'description')) {
            return;
        }

        $connection = Schema::getConnection();
        $driver = $connection->getDriverName();

        if ($driver === 'mysql' || $driver === 'mariadb') {
            $table = $connection->getQueryGrammar()->wrapTable('activity_log');
            $connection->statement("ALTER TABLE {$table} MODIFY description MEDIUMTEXT NOT NULL");
        }
    }

    public function down(): void
    {
        // Narrowing would truncate stored evidence, so the wider column stays.
    }
};
