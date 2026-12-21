<?php

declare(strict_types=1);

namespace Qiick\Audit\Exceptions;

use RuntimeException;

/**
 * Audit export failed because a stored row format could not be read safely.
 *
 * @api
 */
final class AuditExportException extends RuntimeException {}
