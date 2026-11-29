<?php

declare(strict_types=1);

namespace Qiick\Audit;

/*
 * The 0.x names, kept as true aliases of the canonical classes and
 * interfaces until a later release removes them (see UPGRADING.md).
 *
 * An alias, unlike a subclass, is the same type: a beta implementation that
 * declared the old names stays signature-compatible, an object resolved under
 * either name passes either type hint, and the canonical classes stay final.
 *
 * PHP never autoloads a name while checking a parameter type, so an alias
 * registered only on demand would make `AuditActorResolver $resolver` reject
 * the canonical object. The service provider therefore registers every alias
 * in register(); the autoloader below covers an old name used before that (an
 * `implements` or `new` in code loaded earlier). Nothing here loads a class
 * when Composer includes this file, so mutation testing still swaps in the
 * mutated canonical classes.
 */

use Qiick\Audit\Contracts\AuditActorResolverContract;
use Qiick\Audit\Contracts\AuditAnonymiserContract;
use Qiick\Audit\Contracts\OrganisationResolverContract;
use Qiick\Audit\Data\AnonymisationReportData;
use Qiick\Audit\Data\AuditActorData;
use Qiick\Audit\Data\ErasureSubjectData;
use Qiick\Audit\Data\MorphReferenceData;
use Qiick\Audit\Services\ActivityAttributionService;
use Qiick\Audit\Services\ActivityLoggerService;
use Qiick\Audit\Services\AuditCommitService;
use Qiick\Audit\Services\RetentionPurgeService;
use Qiick\Audit\Services\SecretAttributeFloorService;

const DEPRECATED_ALIASES = [
    'Qiick\Audit\Contracts\AnonymisationReport' => AnonymisationReportData::class,
    'Qiick\Audit\Contracts\AuditActor' => AuditActorData::class,
    'Qiick\Audit\Contracts\ErasureSubject' => ErasureSubjectData::class,
    'Qiick\Audit\Contracts\MorphRef' => MorphReferenceData::class,
    'Qiick\Audit\Contracts\AuditActorResolver' => AuditActorResolverContract::class,
    'Qiick\Audit\Contracts\OrganisationResolver' => OrganisationResolverContract::class,
    'Qiick\Audit\Contracts\FleetAuditAnonymiserContract' => AuditAnonymiserContract::class,
    'Qiick\Audit\Support\ActivityAttributor' => ActivityAttributionService::class,
    'Qiick\Audit\Support\ActivityLogger' => ActivityLoggerService::class,
    'Qiick\Audit\Support\AuditCommitService' => AuditCommitService::class,
    'Qiick\Audit\Support\RetentionPurger' => RetentionPurgeService::class,
    'Qiick\Audit\Support\SecretAttributeFloor' => SecretAttributeFloorService::class,
];

/** Registers every 0.x alias; safe to call more than once. */
function registerDeprecatedAliases(): void
{
    foreach (DEPRECATED_ALIASES as $deprecatedName => $canonicalName) {
        if (! class_exists($deprecatedName, false) && ! interface_exists($deprecatedName, false)) {
            class_alias($canonicalName, $deprecatedName);
        }
    }
}

spl_autoload_register(static function (string $requestedName): void {
    if (isset(DEPRECATED_ALIASES[$requestedName])) {
        registerDeprecatedAliases();
    }
});
