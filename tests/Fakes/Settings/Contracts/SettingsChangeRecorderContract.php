<?php

declare(strict_types=1);

namespace Qiick\Settings\Contracts;

use Qiick\Settings\Data\SettingChangeData;

/** Test double of laravel-settings `src/Contracts/SettingsChangeRecorderContract.php`. */
interface SettingsChangeRecorderContract
{
    public function record(SettingChangeData $change): void;
}
