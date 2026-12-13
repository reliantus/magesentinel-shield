<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;

class AdminUserSaveBefore implements ObserverInterface
{
    public const FLAG = '_magesentinel_is_new_admin';

    public function execute(Observer $observer): void
    {
        $user = $observer->getEvent()->getData('object');
        if ($user && !$user->getId()) {
            $user->setData(self::FLAG, true);
        }
    }
}
