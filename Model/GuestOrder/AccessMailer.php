<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\GuestOrder;

use Magento\Framework\App\Area;
use Magento\Framework\Mail\Template\TransportBuilder;
use Magento\Framework\Translate\Inline\StateInterface;
use Magento\Sales\Api\Data\OrderInterface;
use Magento\Store\Model\StoreManagerInterface;

class AccessMailer
{
    public const TEMPLATE_ID = 'magesentinel_guest_order_access';

    public function __construct(
        private readonly TransportBuilder $transportBuilder,
        private readonly StateInterface $inlineTranslation,
        private readonly StoreManagerInterface $storeManager
    ) {
    }

    public function send(OrderInterface $order, string $email, string $token, int $ttlMinutes): void
    {
        $storeId = (int)$order->getStoreId();
        $store = $this->storeManager->getStore($storeId);
        $name = trim((string)$order->getCustomerFirstname() . ' ' . (string)$order->getCustomerLastname());
        $this->inlineTranslation->suspend();
        try {
            $this->transportBuilder
                ->setTemplateIdentifier(self::TEMPLATE_ID)
                ->setTemplateOptions(['area' => Area::AREA_FRONTEND, 'store' => $storeId])
                ->setTemplateVars([
                    'store' => $store,
                    'customer_name' => $name !== '' ? $name : __('Customer'),
                    'order_increment_id' => (string)$order->getIncrementId(),
                    'access_url' => $store->getUrl('magesentinel/order/access', ['_query' => ['t' => $token], '_secure' => true]),
                    'expires_minutes' => $ttlMinutes,
                ])
                ->setFromByScope('sales', $storeId)
                ->addTo($email, $name)
                ->getTransport()
                ->sendMessage();
        } finally {
            $this->inlineTranslation->resume();
        }
    }
}
