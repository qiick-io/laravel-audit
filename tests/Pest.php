<?php

declare(strict_types=1);

use Illuminate\Foundation\Testing\DatabaseMigrations;
use Qiick\Audit\Tests\Support\PackageTestCase;

require __DIR__.'/mutant-process.php';

// Before any purge runs: PHP keeps the function it resolves first.
require_once __DIR__.'/Support/purge-clock.php';
require_once __DIR__.'/Support/seal-as-scheduled.php';

/*
 * Fleet conformance under tests/Conformance is app-scoped (needs a product
 * TestCase + migrated schema). phpunit.xml excludes that directory so the
 * synced suite stays for drift-check without running here.
 */
pest()->extend(PackageTestCase::class)->in('Feature', 'Unit', 'Http');

pest()->extend(PackageTestCase::class)
    ->use(DatabaseMigrations::class)
    ->in('Erasure');
