<?php

declare(strict_types=1);

namespace Qiick\Audit\Tests\Support\Models;

use Illuminate\Database\Eloquent\Model;
use Qiick\Audit\Concerns\HasActivityTrait;

/** A bigint-keyed model that logs and causes activity through HasActivityTrait. */
final class ActiveIntegerRecord extends Model
{
    use HasActivityTrait;

    protected $table = 'integer_keyed_records';

    protected $guarded = [];

    protected function casts(): array
    {
        return ['name' => 'string'];
    }
}
