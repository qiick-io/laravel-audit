<?php

declare(strict_types=1);

namespace Qiick\Audit\Tests\Support\Models;

use Illuminate\Database\Eloquent\Model;
use Qiick\Audit\Concerns\CausesActivity;

/** A bigint-keyed model that uses the deprecated causer trait name. */
final class CausesActivityRecord extends Model
{
    use CausesActivity;

    protected $table = 'integer_keyed_records';

    protected $guarded = [];
}
