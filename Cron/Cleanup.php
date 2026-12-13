<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Cron;

use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\EventLogger;

class Cleanup
{
    public function __construct(private readonly Config $config, private readonly EventLogger $eventLogger)
    {
    }

    public function execute(): void
    {
        $this->eventLogger->purgeOlderThan($this->config->getEventRetentionDays());
    }
}
