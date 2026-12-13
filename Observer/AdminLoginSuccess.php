<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Observer;

use ReliantUs\MageSentinelShield\Model\AlertNotifier;
use ReliantUs\MageSentinelShield\Model\ClientIp;
use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\EventLogger;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;

/**
 * Records every admin login and alerts when an account signs in from an IP never seen before —
 * the most reliable early signal of a stolen/phished admin credential or session.
 */
class AdminLoginSuccess implements ObserverInterface
{
    public function __construct(
        private readonly Config $config,
        private readonly ClientIp $clientIp,
        private readonly RequestInterface $request,
        private readonly EventLogger $eventLogger,
        private readonly AlertNotifier $alertNotifier
    ) {
    }

    public function execute(Observer $observer): void
    {
        if (!$this->config->isEnabled()) {
            return;
        }
        try {
            $user = $observer->getEvent()->getData('user');
            $username = $user ? (string)$user->getUserName() : 'unknown';
            $ip = $this->clientIp->resolve($this->request);
            $fingerprint = hash('sha256', strtolower($username) . '|' . $ip);
            $seenBefore = $this->eventLogger->countByFingerprint('admin_login', $fingerprint) > 0;

            $this->eventLogger->record(
                'admin_login',
                'ADM-LOGIN',
                $seenBefore ? 'info' : 'medium',
                0,
                'login',
                $ip,
                $this->request instanceof HttpRequest ? $this->request : null,
                ['user' => $username, 'new_ip' => !$seenBefore],
                false,
                $fingerprint
            );
            if (!$seenBefore && $this->config->isAdminNewIpAlertEnabled()) {
                $this->alertNotifier->notify(
                    'Admin login from new IP',
                    sprintf("Admin user '%s' signed in from %s for the first time. If this was not expected, "
                        . "lock the account, revoke its sessions and rotate its password.", $username, $ip),
                    'admin_new_ip_' . $fingerprint,
                    false
                );
            }
        } catch (\Throwable) {
            // monitoring must never block an admin login
        }
    }
}
