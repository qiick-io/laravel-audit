<?php

declare(strict_types=1);

/**
 * This repo's settings for the shared `NamingArchitectureTest.php` (qiick standards).
 *
 * Written once by the sync, never overwritten or checked: it is this repo's own.
 * Package-only rules (Laravel namespace, no Foundation in src/, no App\) are in
 * `PackageArchitectureTest.php`.
 *
 * The 0.x public names without a role suffix stay as deprecated aliases, so a
 * beta adopter's binding, type hint or model keeps working; the canonical
 * declarations live in Data, in Contracts with the Contract suffix, or in
 * Concerns with the Trait suffix. Remove an entry in the same pull request
 * that removes its alias.
 */
return [
    'namespace' => 'Qiick\\Audit',

    'ignoring' => [
        'Contracts' => [
            // Canonical: Qiick\Audit\Data\AnonymisationReportData.
            'Qiick\\Audit\\Contracts\\AnonymisationReport',
            // Canonical: Qiick\Audit\Data\AuditActorData.
            'Qiick\\Audit\\Contracts\\AuditActor',
            // Canonical: Qiick\Audit\Contracts\AuditActorResolverContract.
            'Qiick\\Audit\\Contracts\\AuditActorResolver',
            // Canonical: Qiick\Audit\Contracts\AuditAnonymiserContract.
            'Qiick\\Audit\\Contracts\\AuditAnonymiser',
            // Canonical: Qiick\Audit\Data\ErasureSubjectData.
            'Qiick\\Audit\\Contracts\\ErasureSubject',
            // Canonical: Qiick\Audit\Data\MorphReferenceData.
            'Qiick\\Audit\\Contracts\\MorphRef',
            // Canonical: Qiick\Audit\Contracts\OrganisationResolverContract.
            'Qiick\\Audit\\Contracts\\OrganisationResolver',
        ],
        'traits' => [
            // Canonical: Qiick\Audit\Concerns\CausesActivityTrait.
            'Qiick\\Audit\\Concerns\\CausesActivity',
            // Canonical: Qiick\Audit\Concerns\HasActivityTrait.
            'Qiick\\Audit\\Concerns\\HasActivity',
            // Canonical: Qiick\Audit\Concerns\LogsActivityTrait.
            'Qiick\\Audit\\Concerns\\LogsActivity',
        ],
    ],

    'suffixes' => [],

    'controllerPublicMethods' => [],
];
