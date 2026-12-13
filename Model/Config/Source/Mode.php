<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;

class Mode implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => 'block', 'label' => __('Block')],
            ['value' => 'monitor', 'label' => __('Monitor only (log, never block)')],
        ];
    }
}
