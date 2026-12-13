<?php
/**
 * MageSentinel Shield - application-layer security hardening for Adobe Commerce / Magento Open Source.
 */
declare(strict_types=1);

use Magento\Framework\Component\ComponentRegistrar;

ComponentRegistrar::register(ComponentRegistrar::MODULE, 'ReliantUs_MageSentinelShield', __DIR__);
