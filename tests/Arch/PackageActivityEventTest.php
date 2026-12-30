<?php

declare(strict_types=1);

use Qiick\Audit\Services\ActivityChainService;

/**
 * Events this package writes to activity_log.event must stay listed in
 * docs/public-api.md so adopters can ship activity.events.* labels in every locale.
 */
it('documents every package-written activity log event in public-api.md', function (): void {
    $publicApi = (string) file_get_contents(dirname(__DIR__, 2).'/docs/public-api.md');

    $writtenEvents = [
        ActivityChainService::ERASURE_EVENT,
        ActivityChainService::GAP_REVIEW_EVENT,
    ];

    foreach ($writtenEvents as $eventName) {
        expect($publicApi)->toContain('`'.$eventName.'`');
    }
});