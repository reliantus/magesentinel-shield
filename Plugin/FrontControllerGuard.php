<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Plugin;

use ReliantUs\MageSentinelShield\Model\Gatekeeper;
use ReliantUs\MageSentinelShield\Model\Responder;
use ReliantUs\MageSentinelShield\Model\Sanitizer;
use Magento\Framework\App\FrontControllerInterface;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\RequestInterface;
use Psr\Log\LoggerInterface;

/**
 * Runs before routing for storefront, REST, SOAP, GraphQL and admin requests.
 * Fails OPEN on internal errors so a bug in the guard can never take the store down.
 */
class FrontControllerGuard
{
    public function __construct(
        private readonly Gatekeeper $gatekeeper,
        private readonly Responder $responder,
        private readonly Sanitizer $sanitizer,
        private readonly LoggerInterface $logger
    ) {
    }

    public function aroundDispatch(FrontControllerInterface $subject, callable $proceed, RequestInterface $request)
    {
        if ($request instanceof HttpRequest) {
            try {
                $area = $this->gatekeeper->getAreaCode();
                $decision = $this->gatekeeper->evaluate($request, $area);
                if ($decision !== null) {
                    return $this->responder->build($decision, $area);
                }
            } catch (\Throwable $e) {
                $this->logger->error('magesentinel_shield guard error (failing open): ' . $this->sanitizer->clean($e->getMessage()));
            }
        }
        return $proceed($request);
    }
}
