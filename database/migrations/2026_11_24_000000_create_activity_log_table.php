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
 * - schema_version (2 = indexed ownership, 0 and 1 = legacy imports);
 * - request_id (up to 128 characters) for correlation and anonymised_at for provable erasure;
 * - trace_id, the W3C Trace Context trace id (32 lowercase hex characters),
 *   as qiick/laravel-http-basics stores it in idempotency_records.trace_id;
 * - the hash chain (ActivityChainService): chain_key (the organisation, null
 *   = the instance) partitions it, audit:seal fills content_hash and
 *   previous_hash (string(255), tagged `sha256:v1:<hex>` so a new algorithm
 *   sits beside the old one) and personal_digest, a digest of the personal
 *   columns under a per-row personal_salt that erasure deletes, so a link
 *   stays verifiable after its personal data is scrubbed;
 * - batch_uuid, reserved for batches (issue #34): null in 0.x;
 * - actor_principal_public_id and owner_principal_public_id: the principal
 *   that acted (an agent, a key) and the principal it acts for, indexed so
 *   export and erasure find a person's rows without scanning JSON;
 * - retain_until, a per-row legal hold: prune and erasure leave a row alone
 *   until it passes;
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
            $table->index(['subject_type', 'subject_id'], 'activity_log_subject');
            $binary($table->string('causer_type')->nullable());
            $binary($table->string('causer_id', 64)->nullable());
            $table->index(['causer_type', 'causer_id'], 'activity_log_causer');
            $binary($table->uuid('organisation_id')->nullable());
            $table->json('attribute_changes')->nullable();
            $table->json('properties')->nullable();
            $table->unsignedSmallInteger('schema_version')->default(1);
            // 128: qiick/laravel-http-basics accepts request ids of up to 128 characters.
            $binary($table->string('request_id', 128)->nullable())->index();
            $binary($table->char('trace_id', 32)->nullable())->index();
            $binary($table->uuid('actor_principal_public_id')->nullable())->index();
            $binary($table->uuid('owner_principal_public_id')->nullable())->index();
            // Ownership lookups for package writes. Imported rows without them use the legacy reader.
            $binary($table->uuid('subject_morph_uuid')->nullable())->index();
            $binary($table->uuid('causer_morph_uuid')->nullable())->index();
            $binary($table->uuid('api_key_id')->nullable())->index();
            $binary($table->uuid('api_key_created_by')->nullable())->index();
            $table->index(['schema_version', 'id'], 'activity_log_schema_version_id');
            $table->boolean('is_erasure_record')->default(false)->index();
            // `<algorithm>:<version>[:<key id>]:<hex>`; 255 leaves room
            // for a longer digest. The planned algorithm is in docs/reference-schema.md.
            $binary($table->string('content_hash', 255)->nullable())->index();
            $binary($table->string('previous_hash', 255)->nullable())->index();
            $binary($table->string('chain_key', 64)->nullable());
            $binary($table->string('personal_digest', 255)->nullable());
            $binary($table->string('personal_salt', 64)->nullable());
            $binary($table->uuid('batch_uuid')->nullable())->index();
            $table->dateTime('retain_until')->nullable()->index();
            $table->dateTime('anonymised_at')->nullable()->index();
            // No database default: CURRENT_TIMESTAMP follows the session time zone,
            // while the package writes created_at in UTC itself.
            $table->dateTime('created_at')->index();
            $table->dateTime('updated_at')->nullable();

            // The tenant page reads one organisation newest first, and the
            // two retention passes read by log name and age. Each composite
            // also serves its first column alone.
            $table->index(['organisation_id', 'created_at'], 'activity_log_organisation_created_at');
            $table->index(['log_name', 'created_at'], 'activity_log_log_name_created_at');
            // The row id orders unsealed candidates. Positions order sealed rows.
            $table->index(['chain_key', 'id'], 'activity_log_chain_key_id');
            $table->unsignedBigInteger('chain_position')->nullable();
            $table->dateTime('previous_created_at')->nullable();
            // A UNIQUE key on a nullable chain_key would leave the instance chain unprotected.
            $binary($table->string('chain_partition', 64)->nullable()->storedAs("coalesce(chain_key, '')"));
            $table->unique(['chain_partition', 'chain_position'], 'activity_log_chain_position_unique');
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
