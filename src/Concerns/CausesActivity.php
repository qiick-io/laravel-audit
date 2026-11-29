<?php

declare(strict_types=1);

namespace Qiick\Audit\Concerns;

/**
 * @deprecated Use Qiick\Audit\Concerns\CausesActivityTrait. This name stays
 * for 0.x models that already import the Spatie-compatible trait name.
 *
 * @api
 */
trait CausesActivity
{
    use CausesActivityTrait;
}
