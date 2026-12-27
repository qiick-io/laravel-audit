<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Database\Schema\Builder;
use Illuminate\Support\Facades\Schema;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\ActivityChainService;

/** Keeps continuity evidence on the same connection as the rows it covers. */
return new class extends Migration
{
    public function getConnection(): ?string
    {
        return $this->activityModel()->getConnectionName();
    }

    private function activityModel(): Activity
    {
        $configured = config('activitylog.activity_model');

        return is_string($configured) && is_a($configured, Activity::class, true) ? new $configured : new Activity;
    }

    public function up(): void
    {
        $schema = Schema::connection($this->getConnection());
        $activityTable = $this->activityModel()->getTable();

        // MySQL can commit the expansion before the data transaction starts.
        if (! $schema->hasColumn($activityTable, 'retention_digest')) {
            $schema->table($activityTable, fn (Blueprint $table) => $table->string('retention_digest', 255)->nullable());
        }

        if (! $schema->hasTable('audit_chain_evidence')) {
            $this->createEvidenceTable($schema);
        }

        ActivityChainService::initialiseEvidence();
    }

    private function createEvidenceTable(Builder $schema): void
    {
        $connection = $schema->getConnection();
        $collation = match ($connection->getDriverName()) {
            'mysql' => $connection->isMaria() ? 'utf8mb4_nopad_bin' : 'utf8mb4_0900_bin',
            'mariadb' => 'utf8mb4_nopad_bin',
            default => null,
        };

        $schema->create('audit_chain_evidence', function (Blueprint $table) use ($collation): void {
            // Chain partitions must compare exactly as they do in the activity table.
            if ($collation !== null) {
                $table->charset('utf8mb4');
                $table->collation($collation);
            }

            $table->string('activity_table', 64);
            $table->string('chain_partition', 64);
            $table->unsignedBigInteger('first_position');
            $table->unsignedBigInteger('last_position');
            $table->string('previous_hash', 255)->nullable();
            $table->string('content_hash', 255);
            $table->dateTime('created_at');
            $table->string('kind', 32)->nullable();
            $table->string('holds_digest', 255)->nullable();
            $table->string('digest', 255);
            $table->primary(['activity_table', 'chain_partition', 'first_position'], 'audit_chain_evidence_primary');
        });

    }

    public function down(): void
    {
        throw_if(app()->isProduction(), LogicException::class, 'The audit chain evidence table can only be dropped outside production.');

        $schema = Schema::connection($this->getConnection());
        $schema->dropIfExists('audit_chain_evidence');
        $table = $this->activityModel()->getTable();

        if ($schema->hasColumn($table, 'retention_digest')) {
            $schema->table($table, fn (Blueprint $table) => $table->dropColumn('retention_digest'));
        }
    }
};
