<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Controller;

use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Controller\Result\Redirect;
use Magento\Framework\Controller\Result\RedirectFactory;
use Magento\Framework\Message\ManagerInterface;
use Magento\Framework\Stdlib\Cookie\CookieMetadataFactory;
use Magento\Framework\Stdlib\Cookie\PublicCookieMetadata;
use Magento\Framework\Stdlib\CookieManagerInterface;
use Magento\Sales\Api\Data\OrderInterface;
use Magento\Sales\Model\Order;
use Magento\Store\Api\Data\StoreInterface;
use Magento\Store\Model\StoreManagerInterface;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Controller\Order\Access;
use ReliantUs\MageSentinelShield\Model\GuestOrder\AccessToken;
use ReliantUs\MageSentinelShield\Model\GuestOrder\OrderFinder;

class AccessControllerTest extends TestCase
{
    private ?string $redirectedTo = null;
    private array $headers = [];

    private function tokens(): AccessToken
    {
        $config = $this->createStub(DeploymentConfig::class);
        $config->method('get')->willReturn('test-crypt-key');
        return new AccessToken($config);
    }

    private function controller(string $token, ?OrderInterface $order, ?CookieManagerInterface $cookies = null, ?ManagerInterface $messages = null): Access
    {
        $request = $this->createStub(RequestInterface::class);
        $request->method('getParam')->willReturn($token);
        $redirect = $this->createStub(Redirect::class);
        $redirect->method('setPath')->willReturnCallback(function ($path) use ($redirect) {
            $this->redirectedTo = $path;
            return $redirect;
        });
        $redirect->method('setHeader')->willReturnCallback(function ($name, $value) use ($redirect) {
            $this->headers[$name] = $value;
            return $redirect;
        });
        $redirects = $this->createStub(RedirectFactory::class);
        $redirects->method('create')->willReturn($redirect);
        $finder = $this->createStub(OrderFinder::class);
        $finder->method('findByIncrementId')->willReturn($order);
        $store = $this->createStub(StoreInterface::class);
        $store->method('getId')->willReturn(2);
        $stores = $this->createStub(StoreManagerInterface::class);
        $stores->method('getStore')->willReturn($store);
        $metadata = $this->createStub(PublicCookieMetadata::class);
        $metadata->method('setPath')->willReturnSelf();
        $metadata->method('setHttpOnly')->willReturnSelf();
        $metadata->method('setSameSite')->willReturnSelf();
        $metadataFactory = $this->createStub(CookieMetadataFactory::class);
        $metadataFactory->method('createPublicCookieMetadata')->willReturn($metadata);

        return new Access(
            $request, $redirects, $messages ?? $this->createStub(ManagerInterface::class), $this->tokens(), $finder, $stores,
            $cookies ?? $this->createStub(CookieManagerInterface::class), $metadataFactory
        );
    }

    private function order(): OrderInterface
    {
        $order = $this->createStub(Order::class);
        $order->method('getProtectCode')->willReturn('abc123protect');
        $order->method('getIncrementId')->willReturn('000000123');
        return $order;
    }

    public function testValidLinkSetsMagentosGuestCookieAndShowsTheOrder(): void
    {
        $cookies = $this->createMock(CookieManagerInterface::class);
        $cookies->expects($this->once())->method('setPublicCookie')
            ->with('guest-view', base64_encode('abc123protect:000000123'), $this->anything());
        $token = $this->tokens()->create('000000123', 2, 1800);

        $this->controller($token, $this->order(), $cookies)->execute();

        $this->assertSame('sales/guest/view', $this->redirectedTo);
        $this->assertSame('no-referrer', $this->headers['Referrer-Policy']);
        $this->assertStringContainsString('no-store', $this->headers['Cache-Control']);
    }

    public function testInvalidOrExpiredLinkGivesNoCookieAndSendsBackToTheForm(): void
    {
        foreach (['garbage', '', $this->tokens()->create('000000123', 2, 1800, time() - 4000)] as $token) {
            $cookies = $this->createMock(CookieManagerInterface::class);
            $cookies->expects($this->never())->method('setPublicCookie');
            $messages = $this->createMock(ManagerInterface::class);
            $messages->expects($this->once())->method('addErrorMessage');
            $this->controller($token, $this->order(), $cookies, $messages)->execute();
            $this->assertSame('sales/guest/form', $this->redirectedTo);
        }
    }

    public function testLinkForAnotherStoreViewIsRejected(): void
    {
        $cookies = $this->createMock(CookieManagerInterface::class);
        $cookies->expects($this->never())->method('setPublicCookie');
        $this->controller($this->tokens()->create('000000123', 9, 1800), $this->order(), $cookies)->execute();
        $this->assertSame('sales/guest/form', $this->redirectedTo);
    }

    public function testValidTokenForAnOrderThatNoLongerExists(): void
    {
        $cookies = $this->createMock(CookieManagerInterface::class);
        $cookies->expects($this->never())->method('setPublicCookie');
        $this->controller($this->tokens()->create('000000123', 2, 1800), null, $cookies)->execute();
        $this->assertSame('sales/guest/form', $this->redirectedTo);
    }
}
