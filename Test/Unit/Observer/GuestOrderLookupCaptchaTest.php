<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Observer;

use Magento\Framework\App\ActionInterface;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\Response\Http as HttpResponse;
use Magento\Framework\Event\Observer;
use Magento\Framework\UrlInterface;
use Magento\ReCaptchaUi\Model\IsCaptchaEnabledInterface;
use Magento\ReCaptchaUi\Model\RequestHandlerInterface;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Observer\GuestOrderLookupCaptcha;

class GuestOrderLookupCaptchaTest extends TestCase
{
    private function observe(string $module, string $controller, bool $post, ?string $orderId, bool $captchaOn, int $expectedChecks): void
    {
        $request = $this->createStub(HttpRequest::class);
        $request->method('getModuleName')->willReturn($module);
        $request->method('getControllerName')->willReturn($controller);
        $request->method('isPost')->willReturn($post);
        $request->method('getPost')->willReturn($orderId);
        // A plain ActionInterface controller has no getRequest()/getResponse(); the observer must not need them.
        $action = $this->createStub(ActionInterface::class);
        $enabled = $this->createStub(IsCaptchaEnabledInterface::class);
        $enabled->method('isCaptchaEnabledFor')->willReturnCallback(fn ($key) => $captchaOn && $key === 'guest_order_lookup');
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects($this->exactly($expectedChecks))->method('execute')->with('guest_order_lookup');
        $url = $this->createStub(UrlInterface::class);
        $url->method('getUrl')->willReturn('https://shop.test/sales/guest/form/');

        (new GuestOrderLookupCaptcha($enabled, $handler, $url, $this->createStub(HttpResponse::class)))
            ->execute(new Observer(['controller_action' => $action, 'request' => $request]));
    }

    public function testChecksTheLookupFormPost(): void
    {
        $this->observe('sales', 'guest', true, '000000123', true, 1);
    }

    public function testEveryGuestOrderPageIsCoveredNotOnlyTheViewPage(): void
    {
        // Same controller name, any action: posting lookup fields to printInvoice must not bypass the captcha.
        $this->observe('sales', 'guest', true, '1', true, 1);
    }

    public function testIgnoresEverythingElse(): void
    {
        $this->observe('sales', 'guest', false, null, true, 0);          // viewing the form or an order via cookie
        $this->observe('sales', 'guest', true, null, true, 0);           // POST without lookup fields
        $this->observe('customer', 'account', true, '1', true, 0);       // other pages
        $this->observe('sales', 'guest', true, '000000123', false, 0);   // captcha not enabled for this form
    }
}
