<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Controller\Order;

use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Controller\Result\RedirectFactory;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\Message\ManagerInterface;
use Magento\Framework\Stdlib\Cookie\CookieMetadataFactory;
use Magento\Framework\Stdlib\CookieManagerInterface;
use Magento\Sales\Helper\Guest;
use Magento\Store\Model\StoreManagerInterface;
use ReliantUs\MageSentinelShield\Model\GuestOrder\AccessToken;
use ReliantUs\MageSentinelShield\Model\GuestOrder\OrderFinder;

/**
 * Target of the emailed link: verifies the signed token, then gives the visitor the same "guest-view" cookie
 * Magento sets after a successful lookup and sends them to the order page.
 */
class Access implements HttpGetActionInterface
{
    public function __construct(
        private readonly RequestInterface $request,
        private readonly RedirectFactory $redirectFactory,
        private readonly ManagerInterface $messageManager,
        private readonly AccessToken $tokens,
        private readonly OrderFinder $finder,
        private readonly StoreManagerInterface $storeManager,
        private readonly CookieManagerInterface $cookieManager,
        private readonly CookieMetadataFactory $cookieMetadataFactory
    ) {
    }

    public function execute(): ResultInterface
    {
        $redirect = $this->redirectFactory->create();
        // The token is in the URL: keep it out of Referer headers and caches.
        $redirect->setHeader('Referrer-Policy', 'no-referrer', true)
            ->setHeader('Cache-Control', 'no-store, max-age=0', true);

        $claims = $this->tokens->verify((string)$this->request->getParam('t', ''));
        $order = null;
        if ($claims !== null && $claims['store_id'] === (int)$this->storeManager->getStore()->getId()) {
            $order = $this->finder->findByIncrementId($claims['increment_id'], $claims['store_id']);
        }
        if ($order === null) {
            $this->messageManager->addErrorMessage((string)__('This link is invalid or has expired. Please request a new one.'));
            return $redirect->setPath('sales/guest/form');
        }

        $metadata = $this->cookieMetadataFactory->createPublicCookieMetadata()
            ->setPath(Guest::COOKIE_PATH)
            ->setHttpOnly(true)
            ->setSameSite('Lax');
        $this->cookieManager->setPublicCookie(
            Guest::COOKIE_NAME,
            base64_encode($order->getProtectCode() . ':' . $order->getIncrementId()),
            $metadata
        );
        return $redirect->setPath('sales/guest/view');
    }
}
