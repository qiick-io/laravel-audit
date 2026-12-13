<?php

declare(strict_types=1);

namespace Qiick\Audit\Tests\Support;

/** Provides controlled actor contexts without declaring any laravel-access types. */
final readonly class AccessActorResolverFake
{
    public function __construct(private mixed $actorContext) {}

    public function current(): mixed
    {
        return $this->actorContext;
    }
}
