<?php

declare(strict_types=1);

/**
 * This repo's settings for the shared `NamingArchitectureTest.php` (qiick standards).
 *
 * Written once by the sync, never overwritten or checked: it is this repo's own.
 * Package-only rules (Laravel namespace, no Foundation in src/, no App\) are in
 * `PackageArchitectureTest.php`.
 *
 * The 0.x interface and traits below keep their names without a role suffix
 * so a beta adopter's binding or model keeps working; the canonical
 * declarations are in Contracts with the Contract suffix and in Concerns with
 * the Trait suffix. The other 0.x names are class aliases (aliases.php) and
 * need no entry. Remove an entry in the pull request that removes its name.
 */
return [
    'namespace' => 'Qiick\\Audit',

    'ignoring' => [
        'Contracts' => [
            // Canonical: Qiick\Audit\Contracts\AuditAnonymiserContract.
            'Qiick\\Audit\\Contracts\\AuditAnonymiser',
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
