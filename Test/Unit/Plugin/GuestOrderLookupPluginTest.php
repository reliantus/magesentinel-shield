<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Plugin;

use Magento\Framework\App\Http\Context as HttpContext;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\Controller\Result\Redirect;
use Magento\Framework\Controller\Result\RedirectFactory;
use Magento\Framework\Message\ManagerInterface;
use Magento\Sales\Helper\Guest;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Model\ClientIp;
use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\GuestOrder\LookupHandler;
use ReliantUs\MageSentinelShield\Plugin\GuestOrderLookupPlugin;

class GuestOrderLookupPluginTest extends TestCase
{
    private const FORM = [
        'oar_order_id' => '000000123', 'oar_billing_lastname' => 'Smith', 'oar_type' => 'zip', 'oar_zip' => '2000',
    ];

    private function request(array $post): HttpRequest
    {
        $request = $this->createStub(HttpRequest::class);
        $request->method('getPostValue')->willReturn($post);
        return $request;
    }

    private function plugin(bool $emailMode, bool $loggedIn, ?LookupHandler $handler = null, ?ManagerInterface $messages = null): GuestOrderLookupPlugin
    {
        $config = $this->createStub(Config::class);
        $config->method('isGuestOrderEmailLinkEnabled')->willReturn($emailMode);
        $config->method('getGuestOrderLinkMinutes')->willReturn(30);
        $context = $this->createStub(HttpContext::class);
        $context->method('getValue')->willReturn($loggedIn);
        $redirect = $this->createStub(Redirect::class);
        $redirect->method('setPath')->willReturnSelf();
        $factory = $this->createStub(RedirectFactory::class);
        $factory->method('create')->willReturn($redirect);
        $clientIp = $this->createStub(ClientIp::class);
        $clientIp->method('resolve')->willReturn('203.0.113.9');
        return new GuestOrderLookupPlugin(
            $config,
            $handler ?? $this->createStub(LookupHandler::class),
            $context,
            $factory,
            $messages ?? $this->createStub(ManagerInterface::class),
            $clientIp
        );
    }

    public function testEmailModeNeverRunsMagentosLookupSoNoOrderDataIsShown(): void
    {
        $handler = $this->createMock(LookupHandler::class);
        $handler->expects($this->once())->method('schedule')->with(
            ['order_id' => '000000123', 'lastname' => 'Smith', 'type' => 'zip', 'email' => '', 'zip' => '2000'],
            '203.0.113.9'
        );
        $messages = $this->createMock(ManagerInterface::class);
        $messages->expects($this->once())->method('addSuccessMessage');
        $proceeded = false;

        $result = $this->plugin(true, false, $handler, $messages)->aroundLoadValidOrder(
            $this->createStub(Guest::class),
            function () use (&$proceeded) {
                $proceeded = true;
                return true;
            },
            $this->request(self::FORM)
        );

        $this->assertFalse($proceeded, 'Magento must not load the order from posted details');
        $this->assertInstanceOf(Redirect::class, $result);
    }

    public function testAnswerIsIdenticalWhateverTheDetails(): void
    {
        $seen = [];
        foreach ([self::FORM, ['oar_order_id' => '999', 'oar_billing_lastname' => 'Nobody', 'oar_type' => 'email', 'oar_email' => 'x@y.z']] as $post) {
            $messages = $this->createMock(ManagerInterface::class);
            $messages->expects($this->once())->method('addSuccessMessage')->willReturnCallback(function ($text) use (&$seen) {
                $seen[] = $text;
            });
            $this->plugin(true, false, null, $messages)->aroundLoadValidOrder($this->createStub(Guest::class), fn () => true, $this->request($post));
        }
        $this->assertCount(2, $seen);
        $this->assertCount(1, array_unique($seen), 'matching and non-matching details get the very same answer');
        $this->assertStringNotContainsString('000000123', $seen[0], 'and it mentions nothing order-specific');
        $this->assertStringNotContainsString('999', $seen[1]);
    }

    public function testDefaultModeLeavesMagentoUntouched(): void
    {
        $result = $this->plugin(false, false)->aroundLoadValidOrder($this->createStub(Guest::class), fn () => 'core', $this->request(self::FORM));
        $this->assertSame('core', $result);
    }

    public function testLoggedInCustomersAndCookieOnlyVisitsFallThroughToMagento(): void
    {
        $this->assertSame('core', $this->plugin(true, true)->aroundLoadValidOrder($this->createStub(Guest::class), fn () => 'core', $this->request(self::FORM)));
        $this->assertSame('core', $this->plugin(true, false)->aroundLoadValidOrder($this->createStub(Guest::class), fn () => 'core', $this->request([])));
        $this->assertSame('core', $this->plugin(true, false)->aroundLoadValidOrder(
            $this->createStub(Guest::class),
            fn () => 'core',
            $this->request(['oar_order_id' => '1', 'oar_type' => 'zip'])
        ), 'incomplete form data: Magento falls back to the visitor\'s own cookie');
    }

    public function testExtractInputFollowsMagentosCompletenessRules(): void
    {
        $this->assertNotNull(GuestOrderLookupPlugin::extractInput(self::FORM));
        $this->assertNull(GuestOrderLookupPlugin::extractInput([...self::FORM, 'oar_zip' => '']));
        $this->assertNull(GuestOrderLookupPlugin::extractInput([...self::FORM, 'oar_type' => 'phone']));
        $this->assertNull(GuestOrderLookupPlugin::extractInput([...self::FORM, 'oar_order_id' => ['a']]), 'array injection');
        $this->assertSame('x@y.z', GuestOrderLookupPlugin::extractInput([...self::FORM, 'oar_type' => 'email', 'oar_email' => ' x@y.z '])['email']);
    }
}
