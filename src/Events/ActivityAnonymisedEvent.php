<?php

declare(strict_types=1);

namespace Qiick\Audit\Events;

/**
 * Dispatched after every erasure, with the number of rows it anonymised, so
 * the product can report it (design §4). It is dispatched after the outermost
 * transaction commits, so a rolled-back erasure is never reported.
 *
 * @api
 */
final readonly class ActivityAnonymisedEvent
{
    public function __construct(public int $rows) {}
}
