<?php

declare(strict_types=1);

namespace Qiick\Audit\Exceptions;

use RuntimeException;

/**
 * An audit database write failed. The exception carries no SQL or bindings.
 *
 * @api
 */
final class AuditWriteException extends RuntimeException {}
