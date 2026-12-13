<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;
use ReliantUs\MageSentinelShield\Model\Config;

class GuestOrderAccess implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => Config::GUEST_ORDER_DEFAULT, 'label' => __('Magento default (show the order immediately)')],
            ['value' => Config::GUEST_ORDER_EMAIL_LINK, 'label' => __('Email a secure link to the order address (recommended)')],
        ];
    }
}
