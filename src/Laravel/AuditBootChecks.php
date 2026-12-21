<?php

declare(strict_types=1);

namespace Qiick\Audit\Laravel;

use Illuminate\Contracts\Config\Repository as ConfigRepository;
use InvalidArgumentException;
use Qiick\Audit\Actions\CleanActivityLogAction;
use Qiick\Audit\Actions\LogActivityAction;
use Qiick\Audit\Models\Activity;
use Qiick\Audit\Services\RetentionPurgeService;
use Qiick\Audit\Services\SecretAttributeFloorService;
use RuntimeException;

/**
 * The checks that stop the application from booting:
 *
 * - the activity model, the logging action and the clean action are the
 *   package's, or extend them: the public_id, the string-safe scopes, the
 *   server-side attribution and the retention floors live there;
 * - the retention, chain mode and redaction settings are valid at boot;
 * - the published config has no key renamed before 1.0 (`user_agent_max`);
 * - in production, the log is on and written before the response (A9: OWASP,
 *   security events must not be lost or turned off by one env variable).
 *
 * @internal
 */
final readonly class AuditBootChecks
{
    public function __construct(
        private ConfigRepository $config,
        private bool $isProduction,
    ) {}

    public function assert(): void
    {
        $activityModel = $this->config->get('activitylog.activity_model');

        if (! is_string($activityModel) || ! is_a($activityModel, Activity::class, true)) {
            throw new RuntimeException('activitylog.activity_model must extend '.Activity::class.'.');
        }

        $logActivityAction = $this->config->get('activitylog.actions.log_activity');

        if (! is_string($logActivityAction) || ! is_a($logActivityAction, LogActivityAction::class, true)) {
            throw new RuntimeException('activitylog.actions.log_activity must extend '.LogActivityAction::class.': it writes the server-side attribution.');
        }

        $cleanActivityLogAction = $this->config->get('activitylog.actions.clean_log');

        if (! is_string($cleanActivityLogAction) || ! is_a($cleanActivityLogAction, CleanActivityLogAction::class, true)) {
            throw new RuntimeException('activitylog.actions.clean_log must extend '.CleanActivityLogAction::class.': it applies the two retention floors.');
        }

        // Renamed before 1.0. Failing loudly beats silently storing user
        // agents at the default length the product had changed.
        if ($this->config->has('audit.user_agent_max')) {
            throw new RuntimeException('audit.user_agent_max was renamed to audit.user_agent_max_length: rename the key in config/audit.php.');
        }

        // Renamed before 1.0 with the audit:prune command. A leftover block
        // would be ignored, so a product that turned the package schedule off
        // would silently get a second, package-scheduled prune.
        if ($this->config->has('audit.purge')) {
            throw new RuntimeException('audit.purge was renamed to audit.prune: rename the block in config/audit.php.');
        }

        RetentionPurgeService::fromConfig($this->config);
        SecretAttributeFloorService::fromConfig($this->config->get('audit.sensitive_attributes'), $this->config->get('audit.sensitive_parts'));

        if (! is_bool($this->config->get('audit.chain.keyed'))) {
            throw new InvalidArgumentException('audit.chain.keyed must be true or false.');
        }

        $userAgentMaxLength = $this->config->get('audit.user_agent_max_length');

        if (! is_int($userAgentMaxLength) || $userAgentMaxLength < 1) {
            throw new InvalidArgumentException('audit.user_agent_max_length must be a positive integer.');
        }

        if (! $this->isProduction) {
            return;
        }

        if ($this->config->get('activitylog.enabled') !== true) {
            throw new RuntimeException('activitylog.enabled must be true in production: security events must not be turned off.');
        }

        if ($this->config->get('activitylog.buffer.enabled') !== false) {
            throw new RuntimeException('activitylog.buffer.enabled must be false in production: buffered security events are lost when the process dies.');
        }
    }
}
