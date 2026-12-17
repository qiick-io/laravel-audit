<?php

declare(strict_types=1);

/**
 * This repo's settings for the shared `NamingArchitectureTest.php` (qiick standards).
 *
 * Written once by the sync, never overwritten or checked: it is this repo's own.
 * Package-only rules (Laravel namespace, no Foundation in src/, no App\) are in
 * `PackageArchitectureTest.php`. The 0.x ratchet entries were removed when the
 * aliases and wrapper names were removed before the RC.
 */
return [
    'namespace' => 'Qiick\\Audit',

    'ignoring' => [
        'Contracts' => [],
        'traits' => [],
    ],

    // Package roles of its own. PublicApiTest holds every other unsuffixed
    // public name to the "Naming exceptions" list in docs/public-api.md.
    'suffixes' => [
        'Resolvers' => 'Resolver',
    ],

    'controllerPublicMethods' => [],
];
