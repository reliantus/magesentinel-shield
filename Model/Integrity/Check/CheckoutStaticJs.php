<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

use Magento\Framework\App\Filesystem\DirectoryList;

/**
 * Skimmers are frequently appended to deployed checkout / payment JavaScript in pub/static.
 * Any CHANGE to an already-deployed file is reported (new files are expected after deploys / on-demand generation).
 */
class CheckoutStaticJs extends AbstractFileCheck
{
    private const MODULE_PATTERN = '#/(?:Magento_Checkout|Magento_Payment|Magento_Customer|Magento_Paypal|PayPal_Braintree'
        . '|Magento_Braintree|Magento_Vault|Magento_SalesRule|Magento_PaymentServicesPaypal)/.+\.js$#';

    public function getCode(): string
    {
        return 'checkout_static_js';
    }

    public function getLabel(): string
    {
        return 'Deployed checkout & payment JavaScript';
    }

    public function reportsNewItems(): bool
    {
        return false;
    }

    public function run(): array
    {
        $items = [];
        $static = $this->directoryList->getPath(DirectoryList::STATIC_VIEW);
        foreach ($this->files($static . '/frontend') as $path) {
            if (preg_match(self::MODULE_PATTERN, $path) || preg_match('#/(?:requirejs-config|requirejs/require)(?:\.min)?\.js$#', $path)) {
                $rel = $this->relative($path);
                $items[$rel] = ['hash' => (string)hash_file('sha256', $path), 'label' => $rel];
            }
        }
        foreach ($this->files($static . '/_cache/merged') as $path) {
            $rel = $this->relative($path);
            $items[$rel] = ['hash' => (string)hash_file('sha256', $path), 'label' => $rel];
        }
        return ['items' => $items, 'suspicious' => []];
    }
}
