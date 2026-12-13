<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model\Integrity\Check;

use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\Module\PackageInfo;
use Magento\Framework\Module\PackageInfoFactory;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Model\Integrity\Check\CheckoutStaticJs;

class CheckoutStaticJsTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/shield-checkout-js-' . uniqid();
        $frontend = $this->root . '/pub/static/frontend';
        mkdir($frontend . '/Magento/luma/en_US/Magento_Checkout/js', 0777, true);
        file_put_contents($frontend . '/Magento/luma/en_US/Magento_Checkout/js/shopping-cart.js', 'original');
        mkdir($frontend . '/Magento/luma/en_US/Vendor_PayGateway/js', 0777, true);
        file_put_contents($frontend . '/Magento/luma/en_US/Vendor_PayGateway/js/method-renderer.js', 'original');
        mkdir($frontend . '/Magento/luma/en_US/Vendor_Unrelated/js', 0777, true);
        file_put_contents($frontend . '/Magento/luma/en_US/Vendor_Unrelated/js/widget.js', 'original');
    }

    protected function tearDown(): void
    {
        $this->removeDir($this->root);
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach (scandir($dir) ?: [] as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $path = $dir . '/' . $entry;
            is_dir($path) ? $this->removeDir($path) : unlink($path);
        }
        rmdir($dir);
    }

    private function buildCheck(): CheckoutStaticJs
    {
        $directoryList = $this->createMock(DirectoryList::class);
        $directoryList->method('getRoot')->willReturn($this->root);
        $directoryList->method('getPath')->with(DirectoryList::STATIC_VIEW)
            ->willReturn($this->root . '/pub/static');

        $packageInfo = $this->createStub(PackageInfo::class);
        $packageInfo->method('getRequiredBy')->willReturnMap([
            ['magento/module-payment', ['Vendor_PayGateway']],
            ['magento/module-checkout', []],
            ['magento/module-vault', []],
            ['magento/module-quote', []],
        ]);
        $packageInfoFactory = $this->createStub(PackageInfoFactory::class);
        $packageInfoFactory->method('create')->willReturn($packageInfo);

        return new CheckoutStaticJs($directoryList, $packageInfoFactory);
    }

    public function testTracksBothMagentoAndThirdPartyPaymentModules(): void
    {
        $items = $this->buildCheck()->run()['items'];

        $this->assertArrayHasKey('pub/static/frontend/Magento/luma/en_US/Magento_Checkout/js/shopping-cart.js', $items);
        $this->assertArrayHasKey('pub/static/frontend/Magento/luma/en_US/Vendor_PayGateway/js/method-renderer.js', $items);
    }

    public function testDoesNotTrackModulesUnrelatedToPaymentOrCheckout(): void
    {
        $items = $this->buildCheck()->run()['items'];

        $this->assertArrayNotHasKey('pub/static/frontend/Magento/luma/en_US/Vendor_Unrelated/js/widget.js', $items);
    }
}
