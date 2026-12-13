<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Cron;

use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\Integrity\Scanner;

class IntegrityScan
{
    public function __construct(private readonly Config $config, private readonly Scanner $scanner)
    {
    }

    public function execute(): void
    {
        if ($this->config->isEnabled() && $this->config->isIntegrityEnabled()) {
            $this->scanner->scan();
        }
    }
}
