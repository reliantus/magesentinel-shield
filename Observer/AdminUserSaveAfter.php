<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Observer;

use ReliantUs\MageSentinelShield\Model\AlertNotifier;
use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\EventLogger;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;

/**
 * Creating a rogue admin account is the #1 persistence technique after Magento RCE. Alert immediately.
 */
class AdminUserSaveAfter implements ObserverInterface
{
    public function __construct(
        private readonly Config $config,
        private readonly EventLogger $eventLogger,
        private readonly AlertNotifier $alertNotifier
    ) {
    }

    public function execute(Observer $observer): void
    {
        $user = $observer->getEvent()->getData('object');
        if (!$user || !$user->getData(AdminUserSaveBefore::FLAG) || !$this->config->isEnabled()) {
            return;
        }
        $user->unsetData(AdminUserSaveBefore::FLAG);
        try {
            $username = (string)$user->getUserName();
            $email = (string)$user->getEmail();
            $this->eventLogger->record('admin_user', 'ADM-NEW', 'high', 0, 'created', '-', null, [
                'user' => $username, 'email' => $email, 'sapi' => PHP_SAPI,
            ], false);
            $this->alertNotifier->notify(
                'New admin user created',
                sprintf("Admin account '%s' <%s> was created (via %s). Verify this was intentional; attackers create "
                    . "admin users for persistence after exploiting the store.", $username, $email, PHP_SAPI),
                'admin_new_' . $username
            );
        } catch (\Throwable) {
            // never block admin user management
        }
    }
}
