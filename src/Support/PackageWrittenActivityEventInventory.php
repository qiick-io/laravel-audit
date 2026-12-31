<?php

declare(strict_types=1);

namespace Qiick\Audit\Support;

use Qiick\Audit\Services\ActivityChainService;

/**
 * Every `activity_log.event` value this package can write. Keeps
 * docs/public-api.md ("Activity log event labels") aligned with code.
 *
 * @internal
 */
final class PackageWrittenActivityEventInventory
{
    /**
     * @return list<string>
     */
    public static function eventNames(): array
    {
        return [
            ActivityChainService::ERASURE_EVENT,
            ActivityChainService::GAP_REVIEW_EVENT,
            ActivityChainService::BREAK_REVIEW_EVENT,
            ActivityChainService::EVIDENCE_INITIALISED_EVENT,
            ActivityChainService::INITIALISATION_REVIEW_EVENT,
            'created',
            'updated',
            'cleared',
        ];
    }
}
