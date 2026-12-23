<?php

declare(strict_types=1);

namespace Qiick\Audit\Exceptions;

use RuntimeException;

/** @internal Stops a purge before a statement that would start past its time budget. */
final class RetentionDeadlineException extends RuntimeException {}
