<?php

declare(strict_types=1);

namespace Qiick\Audit\Data;

use Illuminate\Database\Eloquent\Model;
use InvalidArgumentException;
use Qiick\Audit\Models\Activity;

/**
 * One morph reference to a model, as activity_log stores it: the morph type
 * from getMorphClass() (the morph map alias when one is set, so a renamed
 * model class still matches its rows) and the key as a string. A string key
 * keeps bigint-keyed models working on PostgreSQL, where comparing a varchar
 * column with an integer fails.
 *
 * @api
 */
final readonly class MorphReferenceData
{
    public function __construct(public string $type, public string $id)
    {
        if ($type === '') {
            throw new InvalidArgumentException('A morph ref needs a type.');
        }

        if ($id === '' || strlen($id) > Activity::MORPH_ID_LENGTH) {
            throw new InvalidArgumentException('A morph ref id must have 1 to '.Activity::MORPH_ID_LENGTH.' characters.');
        }
    }

    public static function of(Model $model): self
    {
        $key = $model->getKey();

        if (! is_int($key) && ! is_string($key)) {
            throw new InvalidArgumentException('A morph ref needs a model with an integer or string key.');
        }

        return new self($model->getMorphClass(), (string) $key);
    }
}
