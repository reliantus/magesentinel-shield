<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Observer;

use Magento\Framework\App\ResponseInterface;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Magento\Framework\UrlInterface;
use Magento\ReCaptchaUi\Model\IsCaptchaEnabledInterface;
use Magento\ReCaptchaUi\Model\RequestHandlerInterface;

/**
 * Validates reCAPTCHA on guest order lookups. Magento ships no captcha type for this form.
 *
 * Runs for every POST to a sales/guest/* page that carries lookup fields, not only sales/guest/view: those pages
 * accept the same fields, so checking one would leave the others as an unprotected way around it.
 */
class GuestOrderLookupCaptcha implements ObserverInterface
{
    public const CAPTCHA_ID = 'guest_order_lookup';

    public function __construct(
        private readonly IsCaptchaEnabledInterface $isCaptchaEnabled,
        private readonly RequestHandlerInterface $requestHandler,
        private readonly UrlInterface $url,
        private readonly ResponseInterface $response
    ) {
    }

    public function execute(Observer $observer): void
    {
        // controller_action_predispatch fires for every storefront action, including plain ActionInterface
        // controllers that have no getRequest()/getResponse(). Use the event's request and the shared response.
        $request = $observer->getRequest();
        if ($request->getModuleName() !== 'sales' || $request->getControllerName() !== 'guest'
            || !$request->isPost() || $request->getPost('oar_order_id') === null
            || !$this->isCaptchaEnabled->isCaptchaEnabledFor(self::CAPTCHA_ID)
        ) {
            return;
        }
        $this->requestHandler->execute(
            self::CAPTCHA_ID,
            $request,
            $this->response,
            $this->url->getUrl('sales/guest/form')
        );
    }
}
