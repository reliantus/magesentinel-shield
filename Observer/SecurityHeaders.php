<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Observer;

use ReliantUs\MageSentinelShield\Model\Config;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\Response\Http as HttpResponse;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;

/**
 * Adds browser-side hardening headers without overriding values set elsewhere (CSP stays with Magento_Csp).
 */
class SecurityHeaders implements ObserverInterface
{
    public function __construct(private readonly Config $config)
    {
    }

    public function execute(Observer $observer): void
    {
        if (!$this->config->isEnabled() || !$this->config->areHeadersEnabled()) {
            return;
        }
        $response = $observer->getEvent()->getData('response');
        $request = $observer->getEvent()->getData('request');
        if (!$response instanceof HttpResponse) {
            return;
        }
        $this->setIfMissing($response, 'X-Content-Type-Options', 'nosniff');
        $this->setIfMissing($response, 'Referrer-Policy', $this->config->getReferrerPolicy());
        $this->setIfMissing($response, 'X-Permitted-Cross-Domain-Policies', 'none');
        // same-origin-allow-popups keeps PayPal / 3-D Secure pop-up flows working.
        $this->setIfMissing($response, 'Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
        $policy = $this->config->getPermissionsPolicy();
        if ($policy !== '') {
            $this->setIfMissing($response, 'Permissions-Policy', $policy);
        }
        if ($this->config->isHstsEnabled() && $request instanceof HttpRequest && $request->isSecure()) {
            $this->setIfMissing(
                $response,
                'Strict-Transport-Security',
                'max-age=' . $this->config->getHstsMaxAge() . '; includeSubDomains'
            );
        }
        if (!headers_sent()) {
            header_remove('X-Powered-By');
        }
    }

    private function setIfMissing(HttpResponse $response, string $name, string $value): void
    {
        if (!$response->getHeader($name)) {
            $response->setHeader($name, $value, true);
        }
    }
}
