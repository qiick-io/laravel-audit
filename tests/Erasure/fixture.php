<?php

declare(strict_types=1);

use Illuminate\Database\Eloquent\Relations\Relation;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Qiick\Audit\Erasure\AuditEraser;
use Qiick\Audit\Tests\Support\Models\AuthenticatableRecord;
use Qiick\Standards\Erasure\Support\ErasureFixture;
use Qiick\Standards\Erasure\Support\ErasurePerson;

/**
 * The audit table is the only store. The package writes no cache, file or
 * secondary connection containing a person's data. User references include
 * the current alias and historical class name, with the user already deleted.
 */
return new class implements ErasureFixture
{
    public function packageName(): string
    {
        return 'qiick/laravel-audit';
    }

    public function eraserClass(): string
    {
        return AuditEraser::class;
    }

    public function connectionName(): ?string
    {
        return null;
    }

    public function tables(): array
    {
        return [
            'activity_log' => [
                'id' => 'other',
                'public_id' => 'other',
                'log_name' => 'other',
                'description' => 'personal',
                'event' => 'other',
                'subject_type' => 'other',
                'subject_id' => 'retained',
                'causer_type' => 'other',
                'causer_id' => 'retained',
                // Principal public UUIDs, kept like the morph ids as evidence.
                'actor_principal_public_id' => 'retained',
                'owner_principal_public_id' => 'retained',
                'subject_morph_uuid' => 'retained',
                'causer_morph_uuid' => 'retained',
                'api_key_id' => 'personal',
                'api_key_created_by' => 'personal',
                'organisation_id' => 'other',
                'attribute_changes' => 'personal',
                'properties' => 'personal',
                'schema_version' => 'other',
                'request_id' => 'other',
                // A random W3C trace id, not a person's.
                'trace_id' => 'other',
                // Reserved (issue #34): the planned hash covers no personal column,
                // so erasure never needs to touch it or break the chain.
                'content_hash' => 'other',
                'previous_hash' => 'other',
                'chain_key' => 'other',
                'chain_partition' => 'other',
                'chain_position' => 'other',
                'previous_created_at' => 'other',
                'is_erasure_record' => 'other',
                // A salted digest; erasure deletes the salt, so it confirms nothing after.
                'personal_digest' => 'other',
                'personal_salt' => 'other',
                'batch_uuid' => 'other',
                'retain_until' => 'other',
                'retention_digest' => 'other',
                'anonymised_at' => 'other',
                'created_at' => 'other',
                'updated_at' => 'other',
            ],
            'audit_chain_evidence' => [
                'activity_table' => 'other',
                'chain_partition' => 'other',
                'first_position' => 'other',
                'last_position' => 'other',
                'previous_hash' => 'other',
                'content_hash' => 'other',
                'created_at' => 'other',
                'kind' => 'other',
                'holds_digest' => 'other',
                'digest' => 'other',
            ],
        ];
    }

    public function retainedCleartextColumns(): array
    {
        return [
            'activity_log.subject_id' => 'legal_obligation',
            'activity_log.causer_id' => 'legal_obligation',
            'activity_log.subject_morph_uuid' => 'legal_obligation',
            'activity_log.causer_morph_uuid' => 'legal_obligation',
            'activity_log.actor_principal_public_id' => 'legal_obligation',
            'activity_log.owner_principal_public_id' => 'legal_obligation',
        ];
    }

    public function diskPaths(ErasurePerson $person): array
    {
        return [];
    }

    public function additionalConnections(): array
    {
        return [];
    }

    public function makePerson(): ErasurePerson
    {
        config()->set('auth.providers.users.model', AuthenticatableRecord::class);

        return ErasurePerson::fresh((string) Str::ulid());
    }

    public function seed(ErasurePerson $person, ?string $organisationId): void
    {
        [$email, $username, $name] = $person->identifiers;
        [$ipAddress, $userAgent] = $person->otherPersonalValues;
        [$principalId, $credentialId] = $person->publicIds;
        $attributes = [
            'organisation_id' => $organisationId,
            'created_at' => '2026-11-25 12:00:00',
            'log_name' => 'auth',
            'event' => 'updated',
            'actor_principal_public_id' => null,
            'owner_principal_public_id' => null,
            'schema_version' => 2,
            'subject_morph_uuid' => null,
            'causer_morph_uuid' => null,
            'api_key_id' => null,
            'api_key_created_by' => null,
        ];

        DB::table('activity_log')->insert([
            [
                ...$attributes,
                'public_id' => (string) Str::uuid7(),
                'subject_type' => AuthenticatableRecord::class,
                'subject_id' => $person->userId,
                'causer_type' => 'principal',
                'causer_id' => $principalId,
                'causer_morph_uuid' => $principalId,
                'description' => "Signed in as {$email}",
                'properties' => json_encode(['ip' => $ipAddress, 'userAgent' => $userAgent, 'username' => $username], JSON_THROW_ON_ERROR),
                'attribute_changes' => json_encode(['attributes' => ['email' => $email]], JSON_THROW_ON_ERROR),
            ],
            [
                ...$attributes,
                'public_id' => (string) Str::uuid7(),
                'subject_type' => null,
                'subject_id' => null,
                'causer_type' => 'audit-user',
                'causer_id' => $person->userId,
                'description' => "Changed the account recovery phone for {$email}",
                'properties' => json_encode(['user_agent' => $userAgent], JSON_THROW_ON_ERROR),
                'attribute_changes' => json_encode(['old' => ['contact' => ['email' => $email]]], JSON_THROW_ON_ERROR),
            ],
            [
                ...$attributes,
                'public_id' => (string) Str::uuid7(),
                'subject_type' => 'api-key',
                'subject_id' => $credentialId,
                'subject_morph_uuid' => $credentialId,
                'api_key_id' => $credentialId,
                'api_key_created_by' => $person->userPublicId,
                'causer_type' => null,
                'causer_id' => null,
                'description' => "Created a key for {$email}",
                'properties' => json_encode(['api_key_id' => $credentialId, 'api_key_created_by' => $person->userPublicId], JSON_THROW_ON_ERROR),
                'attribute_changes' => json_encode(['attributes' => ['firstName' => $name]], JSON_THROW_ON_ERROR),
            ],
            [
                ...$attributes,
                'public_id' => (string) Str::uuid7(),
                'subject_type' => 'invoice',
                'subject_id' => '77',
                'api_key_id' => $credentialId,
                'causer_type' => null,
                'causer_id' => null,
                'description' => "Invoice updated using {$email} or +39 333 123 4567",
                'properties' => json_encode([
                    'api_key_id' => $credentialId,
                    'api_key_prefix' => 'display-'.substr($credentialId, 0, 8),
                    'ip' => $ipAddress,
                    'user_agent' => $userAgent,
                ], JSON_THROW_ON_ERROR),
                'attribute_changes' => json_encode(['old' => ['contact' => ['first_name' => 'Invoice contact', 'email' => $email]]], JSON_THROW_ON_ERROR),
            ],
            [
                // The person's agent acted for them; found only by the principal columns.
                ...$attributes,
                'public_id' => (string) Str::uuid7(),
                'subject_type' => null,
                'subject_id' => null,
                'causer_type' => null,
                'causer_id' => null,
                'actor_principal_public_id' => strtolower($principalId),
                'owner_principal_public_id' => strtolower($person->userPublicId),
                'description' => "Agent drafted a reply for {$email}",
                'properties' => json_encode(['ip' => $ipAddress], JSON_THROW_ON_ERROR),
                'attribute_changes' => json_encode(['attributes' => ['email' => $email]], JSON_THROW_ON_ERROR),
            ],
        ]);
    }

    public function supportsOrganisationScope(): bool
    {
        return true;
    }

    public function organisationScopedTables(): array
    {
        return ['activity_log'];
    }

    public function cacheKeys(ErasurePerson $person): array
    {
        return [];
    }

    public function call(Closure $erase): object
    {
        $previousMorphMap = Relation::morphMap();
        Relation::morphMap(['audit-user' => AuthenticatableRecord::class], false);

        try {
            return $erase();
        } finally {
            Relation::morphMap($previousMorphMap, false);
        }
    }
};
