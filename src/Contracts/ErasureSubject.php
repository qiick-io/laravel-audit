<?php

declare(strict_types=1);

namespace Qiick\Audit\Contracts;

use Qiick\Audit\Data\ErasureSubjectData;

/**
 * @deprecated Use Qiick\Audit\Data\ErasureSubjectData. This name stays for
 * 0.x callers and for implementations of the 0.x anonymiser contract.
 *
 * @api
 */
// @pest-arch-ignore-next-line — deprecated 0.x value object; Data name is canonical
final readonly class ErasureSubject extends ErasureSubjectData {}
