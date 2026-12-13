<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Logger;

use Magento\Framework\Logger\Handler\Base;
use Monolog\Logger;

class Handler extends Base
{
    /** @var string */
    protected $fileName = '/var/log/magesentinel.log';

    /** @var int */
    protected $loggerType = Logger::INFO;
}
