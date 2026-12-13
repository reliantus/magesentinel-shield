<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\GuestOrder;

use Magento\Sales\Api\Data\OrderInterface;
use Magento\Sales\Api\OrderRepositoryInterface;
use Magento\Framework\Api\SearchCriteriaBuilder;
use Magento\Store\Model\StoreManagerInterface;

/**
 * Finds a guest order the same way Magento's "Orders and Returns" lookup does: order number in the current
 * store, billing last name, and billing email or ZIP code (case-insensitive, trimmed).
 */
class OrderFinder
{
    public function __construct(
        private readonly OrderRepositoryInterface $orderRepository,
        private readonly SearchCriteriaBuilder $searchCriteriaBuilder,
        private readonly StoreManagerInterface $storeManager
    ) {
    }

    /**
     * @param array{order_id: string, lastname: string, type: string, email: string, zip: string} $input
     */
    public function findMatching(array $input): ?OrderInterface
    {
        $order = $this->findByIncrementId($input['order_id'], (int)$this->storeManager->getStore()->getId());
        return $order !== null && $this->matches($order, $input) ? $order : null;
    }

    public function findByIncrementId(string $incrementId, int $storeId): ?OrderInterface
    {
        $items = $this->orderRepository->getList(
            $this->searchCriteriaBuilder
                ->addFilter('increment_id', $incrementId)
                ->addFilter('store_id', $storeId)
                ->setPageSize(1)
                ->create()
        )->getItems();
        return $items ? array_shift($items) : null;
    }

    /**
     * @param array{lastname: string, type: string, email: string, zip: string} $input
     */
    public function matches(OrderInterface $order, array $input): bool
    {
        $billing = $order->getBillingAddress();
        if ($billing === null || $this->normalize($input['lastname']) !== $this->normalize((string)$billing->getLastname())) {
            return false;
        }
        return match ($input['type']) {
            'email' => $this->normalize($input['email']) === $this->normalize((string)$billing->getEmail()),
            'zip' => $this->normalize($input['zip']) === $this->normalize((string)$billing->getPostcode()),
            default => false,
        };
    }

    private function normalize(string $value): string
    {
        return trim(strtolower($value));
    }
}
