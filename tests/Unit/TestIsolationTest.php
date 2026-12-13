<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;

it('blocks unexpected HTTP requests and processes in package tests', function (): void {
    expect(Http::preventingStrayRequests())->toBeTrue()
        ->and(Process::preventingStrayProcesses())->toBeTrue();
});
