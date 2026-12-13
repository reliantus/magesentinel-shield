<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Observer;

use ReliantUs\MageSentinelShield\Model\ClientIp;
use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\EventLogger;
use ReliantUs\MageSentinelShield\Model\ThreatScore;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;

/**
 * Failed admin logins raise the source IP's threat score; repeated failures lead to an IP ban
 * (Magento's own lockout only protects the targeted account, not against spraying many accounts).
 */
class AdminLoginFailed implements ObserverInterface
{
    public function __construct(
        private readonly Config $config,
        private readonly ClientIp $clientIp,
        private readonly RequestInterface $request,
        private readonly EventLogger $eventLogger,
        private readonly ThreatScore $threatScore
    ) {
    }

    public function execute(Observer $observer): void
    {
        if (!$this->config->isEnabled()) {
            return;
        }
        try {
            $ip = $this->clientIp->resolve($this->request);
            $score = $this->config->getFailedAdminLoginScore();
            $this->eventLogger->record(
                'admin_login',
                'ADM-FAIL',
                'medium',
                $score,
                'failed',
                $ip,
                $this->request instanceof HttpRequest ? $this->request : null,
                ['user' => (string)$observer->getEvent()->getData('user_name')],
                false
            );
            $this->threatScore->add($ip, $score, 'failed admin login');
        } catch (\Throwable) {
            // never interfere with the authentication flow
        }
    }
}
