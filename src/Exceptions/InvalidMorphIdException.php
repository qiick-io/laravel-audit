<?php

declare(strict_types=1);

namespace Qiick\Audit\Exceptions;

use InvalidArgumentException;

/**
 * An audit subject or causer key cannot be stored in a morph ID column.
 *
 * @api
 */
final class InvalidMorphIdException extends InvalidArgumentException {}
