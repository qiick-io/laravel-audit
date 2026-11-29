<?php

declare(strict_types=1);

namespace Qiick\Audit\Contracts;

use Qiick\Audit\Data\MorphReferenceData;

/**
 * @deprecated Use Qiick\Audit\Data\MorphReferenceData. This name stays for
 * 0.x callers of the erasure subject and its anonymiser contract.
 *
 * @api
 */
// @pest-arch-ignore-next-line — deprecated 0.x value object; Data name is canonical
readonly class MorphRef extends MorphReferenceData {}
