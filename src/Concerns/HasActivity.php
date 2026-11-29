<?php

declare(strict_types=1);

namespace Qiick\Audit\Concerns;

/**
 * @deprecated Use Qiick\Audit\Concerns\HasActivityTrait. This name stays for
 * 0.x models that already import the Spatie-compatible trait name.
 *
 * @api
 */
trait HasActivity
{
    use HasActivityTrait;
}
