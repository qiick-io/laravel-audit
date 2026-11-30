<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\ColumnDefinition;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

/**
 * The shared activity_log table (design §3, final for 1.0).
 *
 * Spatie's standard name and columns, so Spatie keeps working unchanged, with:
 * - string(64) morph ids, so bigint, UUID and ULID keys all fit;
 * - public_id (UUID v7), the only id that leaves the database;
 * - organisation_id as uuid, joinable with a uuid organisation key on PostgreSQL;
 * - schema_version (1 = current row format, 0 = legacy externa row);
 * - request_id (up to 128 characters) for correlation and anonymised_at for provable erasure;
 * - trace_id, the W3C Trace Context trace id (32 lowercase hex characters),
 *   as qiick/laravel-http-basics stores it in idempotency_records.trace_id;
 * - content_hash, previous_hash and batch_uuid, reserved for the hash chain
 *   and for batches (issue #34): always null in 0.x, added now so the
 *   features need no migration on the table frozen at 1.0, and indexed for
 *   the planned lookups;
 * - NO PAD binary collations for case-exact identifiers on MySQL and MariaDB,
 *   so `Ada` and `Ada ` are different people and no Unicode folding can merge
 *   identifiers from two tenants;
 * - DATETIME columns, never MySQL TIMESTAMP (which ends on 2038-01-19), and
 *   a NOT NULL created_at, written in UTC by the code, so the retention
 *   purge sees every row.
 *
 * No foreign keys: activity morphs never cascade, and audit rows are
 * anonymised, never deleted or hidden. Editable here until 1.0.0.
 */
return new class extends Migration
{
    public function up(): void
    {
        // MySQL 8 and MariaDB name the NO PAD binary collation differently.
        // SQLite compares text byte for byte by default; PostgreSQL is case
        // sensitive with its default collation, so neither needs an override.
        $binaryCollation = match (DB::getDriverName()) {
            'mysql' => DB::connection()->isMaria() ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin',
            'mariadb' => 'utf8mb4_nopad_bin',
            default => null,
        };

        /** Apply the engine's case-exact collation to an identifier column. */
        $binary = static function (ColumnDefinition $column) use ($binaryCollation): ColumnDefinition {
            if ($binaryCollation !== null) {
                $column->collation($binaryCollation);
            }

            return $column;
        };

        Schema::create('activity_log', function (Blueprint $table) use ($binary): void {
            $table->id();
            $binary($table->uuid('public_id'))->unique();
            $table->string('log_name')->nullable();
            $table->text('description');
            $table->string('event')->nullable()->index();
            $binary($table->string('subject_type')->nullable());
            $binary($table->string('subject_id', 64)->nullable());
            $table->index(['subject_type', 'subject_id'], 'subject');
            $binary($table->string('causer_type')->nullable());
            $binary($table->string('causer_id', 64)->nullable());
            $table->index(['causer_type', 'causer_id'], 'causer');
            $binary($table->uuid('organisation_id')->nullable());
            $table->json('attribute_changes')->nullable();
            $table->json('properties')->nullable();
            $table->unsignedSmallInteger('schema_version')->default(1);
            // 128: qiick/laravel-http-basics accepts request ids of up to 128 characters.
            $binary($table->string('request_id', 128)->nullable())->index();
            $binary($table->char('trace_id', 32)->nullable())->index();
            // SHA-256 as 64 hex characters; the planned algorithm is in docs/reference-schema.md.
            $binary($table->char('content_hash', 64)->nullable())->index();
            $binary($table->char('previous_hash', 64)->nullable())->index();
            $binary($table->uuid('batch_uuid')->nullable())->index();
            $table->dateTime('anonymised_at')->nullable();
            // No database default: CURRENT_TIMESTAMP follows the session time zone,
            // while the package writes created_at in UTC itself.
            $table->dateTime('created_at')->index();
            $table->dateTime('updated_at')->nullable();

            // The tenant page reads one organisation newest first, and the
            // two retention passes read by log name and age. Each composite
            // also serves its first column alone.
            $table->index(['organisation_id', 'created_at'], 'activity_log_organisation_created_at');
            $table->index(['log_name', 'created_at'], 'activity_log_log_name_created_at');
        });
    }

    /**
     * Dropping the table deletes the audit evidence, so in production it is
     * refused while the table has rows. Laravel's migrate:fresh and
     * db:wipe drop tables without calling down(): never run them against a
     * production database.
     */
    public function down(): void
    {
        if (app()->isProduction() && Schema::hasTable('activity_log') && DB::table('activity_log')->exists()) {
            throw new RuntimeException('activity_log has rows: rolling back its migration in production would delete audit evidence.');
        }

        Schema::dropIfExists('activity_log');
    }
};
