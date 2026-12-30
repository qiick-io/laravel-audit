<?php

declare(strict_types=1);

use Qiick\Audit\Support\PackageWrittenActivityEventInventory;

/**
 * The inventory in src and the "Activity log event labels" table in
 * docs/public-api.md must list the same event names.
 */
it('lists the same activity log events in public-api.md as the package inventory', function (): void {
    $publicApi = (string) file_get_contents(dirname(__DIR__, 2).'/docs/public-api.md');

    $sectionStart = strpos($publicApi, '## Activity log event labels');

    expect($sectionStart)->not->toBeFalse();

    $sectionEnd = strpos($publicApi, '## Events', $sectionStart);
    $section = $sectionEnd === false
        ? substr($publicApi, $sectionStart)
        : substr($publicApi, $sectionStart, $sectionEnd - $sectionStart);

    preg_match_all('/^\| `([a-z][a-z0-9._-]*)` \|/m', $section, $tableMatches);

    $documentedEvents = array_values(array_unique($tableMatches[1]));
    sort($documentedEvents);

    $inventoryEvents = PackageWrittenActivityEventInventory::eventNames();
    sort($inventoryEvents);

    expect($documentedEvents)->toBe($inventoryEvents);
});
