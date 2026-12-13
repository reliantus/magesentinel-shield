<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\Module\PackageInfoFactory;

/**
 * Skimmers are frequently appended to deployed checkout / payment JavaScript in pub/static.
 * Any CHANGE to an already-deployed file is reported (new files are expected after deploys / on-demand generation).
 */
class CheckoutStaticJs extends AbstractFileCheck
{
    /** Always tracked, regardless of declared module dependencies. */
    private const BASE_MODULES = [
        'Magento_Checkout', 'Magento_Payment', 'Magento_Customer', 'Magento_Paypal', 'PayPal_Braintree',
        'Magento_Braintree', 'Magento_Vault', 'Magento_SalesRule', 'Magento_PaymentServicesPaypal',
    ];

    /**
     * Packages a third-party payment/checkout integration directly depends on, used to discover it.
     * PackageInfo::getRequiredBy() takes a package name (e.g. "magento/module-payment"), not a module
     * name, despite the similarly-named getRequire()/getConflict() taking and returning module names.
     */
    private const INTEGRATION_POINTS = [
        'magento/module-payment', 'magento/module-checkout', 'magento/module-vault', 'magento/module-quote',
    ];

    private ?string $modulePattern = null;

    public function __construct(DirectoryList $directoryList, private readonly PackageInfoFactory $packageInfoFactory)
    {
        parent::__construct($directoryList);
    }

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

    /**
     * Any module that any payment/checkout extension point module is "required by" is a payment or checkout
     * integration module, whether Magento-branded or third-party (e.g. a non-Magento payment gateway module).
     */
    private function modulePattern(): string
    {
        if ($this->modulePattern === null) {
            $modules = self::BASE_MODULES;
            $packageInfo = $this->packageInfoFactory->create();
            foreach (self::INTEGRATION_POINTS as $integrationPoint) {
                foreach ($packageInfo->getRequiredBy($integrationPoint) as $module) {
                    $modules[] = $module;
                }
            }
            $modules = array_unique($modules);
            $this->modulePattern = '#/(?:' . implode('|', array_map('preg_quote', $modules)) . ')/.+\.js$#';
        }
        return $this->modulePattern;
    }

    public function run(): array
    {
        $items = [];
        $static = $this->directoryList->getPath(DirectoryList::STATIC_VIEW);
        $modulePattern = $this->modulePattern();
        foreach ($this->files($static . '/frontend') as $path) {
            if (preg_match($modulePattern, $path) || preg_match('#/(?:requirejs-config|requirejs/require)(?:\.min)?\.js$#', $path)) {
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
