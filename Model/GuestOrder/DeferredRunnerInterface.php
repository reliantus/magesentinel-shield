<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\GuestOrder;

interface DeferredRunnerInterface
{
    /** Runs the job after the HTTP response has been delivered to the client. */
    public function run(callable $job): void;
}
