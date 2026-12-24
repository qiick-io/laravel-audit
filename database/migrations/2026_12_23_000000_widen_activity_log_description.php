<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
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
        if (! in_array(Schema::getConnection()->getDriverName(), ['mysql', 'mariadb'], true) || ! Schema::hasTable('activity_log')) {
            return;
        }

        $description = array_column(Schema::getColumns('activity_log'), null, 'name')['description'] ?? null;

        // A product that already widened the column keeps it: LONGTEXT must not shrink.
        if ($description === null || in_array($description['type_name'], ['mediumtext', 'longtext'], true)) {
            return;
        }

        // MODIFY resets every attribute it does not repeat.
        Schema::table('activity_log', function (Blueprint $table) use ($description): void {
            $table->addColumn('mediumText', 'description', [
                'nullable' => $description['nullable'],
                'collation' => $description['collation'],
                'comment' => $description['comment'],
            ])->change();
        });
    }

    public function down(): void
    {
        // Narrowing would truncate stored evidence, so the wider column stays.
    }
};
