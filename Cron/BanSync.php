<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Cron;

use ReliantUs\MageSentinelShield\Model\BanManager;
use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\EventLogger;

class BanSync
{
    public function __construct(
        private readonly Config $config,
        private readonly BanManager $banManager,
        private readonly EventLogger $eventLogger
    ) {
    }

    public function execute(): void
    {
        if ($this->config->isEnabled()) {
            $this->banManager->sync();
            // Summaries for minutes whose overflow was not followed by another event.
            $this->eventLogger->flushSuppressed();
        }
    }
}
