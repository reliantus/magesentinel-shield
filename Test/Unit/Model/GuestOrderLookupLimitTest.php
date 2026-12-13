<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model;

use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\State;
use Magento\Framework\ObjectManagerInterface;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Model\AlertNotifier;
use ReliantUs\MageSentinelShield\Model\BanManager;
use ReliantUs\MageSentinelShield\Model\ClientIp;
use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\EndpointClassifier;
use ReliantUs\MageSentinelShield\Model\EventLogger;
use ReliantUs\MageSentinelShield\Model\Gatekeeper;
use ReliantUs\MageSentinelShield\Model\Inspector\Normalizer;
use ReliantUs\MageSentinelShield\Model\Inspector\RequestInspector;
use ReliantUs\MageSentinelShield\Model\Inspector\SignatureLibrary;
use ReliantUs\MageSentinelShield\Model\IpMatcher;
use ReliantUs\MageSentinelShield\Model\RateLimiter;
use ReliantUs\MageSentinelShield\Model\ThreatScore;
use ReliantUs\MageSentinelShield\Test\Unit\Fixture\InMemoryStateStore;

/** End-to-end behaviour of the guest order lookup limits inside the Gatekeeper. */
class GuestOrderLookupLimitTest extends TestCase
{
    private string $ip = '198.51.100.1';

    private function gatekeeper(): Gatekeeper
    {
        $config = $this->createStub(Config::class);
        $config->method('isEnabled')->willReturn(true);
        $config->method('isRateLimitEnabled')->willReturn(true);
        $config->method('getBlockScore')->willReturn(10);
        $config->method('getRateLimit')->willReturnMap([
            ['order_lookup', [10, 600]],
            ['order_lookup_order', [5, 3600]],
            ['global', [0, 60]],
        ]);
        $state = $this->createStub(State::class);
        $state->method('getAreaCode')->willReturn('frontend');
        $clientIp = $this->createStub(ClientIp::class);
        $clientIp->method('resolve')->willReturnCallback(fn () => $this->ip);
        $ban = $this->createStub(BanManager::class);
        $ban->method('isBanned')->willReturn(false);

        return new Gatekeeper(
            $config,
            $state,
            $clientIp,
            new IpMatcher(),
            $ban,
            new RequestInspector(new Normalizer(), new SignatureLibrary()),
            new EndpointClassifier(),
            new RateLimiter(new InMemoryStateStore()),
            $this->createStub(ThreatScore::class),
            $this->createStub(EventLogger::class),
            $this->createStub(AlertNotifier::class),
            $this->createStub(ObjectManagerInterface::class)
        );
    }

    private function lookup(string $orderId, string $uri = '/sales/guest/view/'): HttpRequest
    {
        $post = ['oar_order_id' => $orderId, 'oar_billing_lastname' => 'Smith', 'oar_type' => 'zip', 'oar_zip' => '2000'];
        $request = $this->createStub(HttpRequest::class);
        $request->method('getMethod')->willReturn('POST');
        $request->method('getRequestUri')->willReturn($uri);
        $request->method('getParam')->willReturn(null);
        $request->method('getContent')->willReturn('');
        $request->method('getPost')->willReturnCallback(fn ($key = null) => $key === null ? $post : ($post[$key] ?? null));
        return $request;
    }

    public function testSameOrderGuessedFromRotatingIpsIsStopped(): void
    {
        $gatekeeper = $this->gatekeeper();
        $blockedAt = null;
        for ($i = 1; $i <= 20; $i++) {
            $this->ip = '203.0.113.' . $i; // a different IP every time: per-IP limits never trigger
            $decision = $gatekeeper->evaluate($this->lookup('000000123'), 'frontend');
            if ($decision !== null) {
                $blockedAt ??= $i;
                $this->assertSame(429, $decision->statusCode);
                $this->assertSame('RL-ORDER_LOOKUP_ORDER', $decision->ruleId);
            }
        }
        $this->assertSame(6, $blockedAt, 'attempt 6 against one order is refused, whatever the IP');
    }

    public function testOrderNumberVariantsShareOneCounter(): void
    {
        $gatekeeper = $this->gatekeeper();
        $variants = ['000000123', ' 000000123', '000000123 ', "000000123\n", '000000123', '000000123'];
        $decision = null;
        foreach ($variants as $i => $number) {
            $this->ip = '203.0.113.' . ($i + 1);
            $decision = $gatekeeper->evaluate($this->lookup($number), 'frontend');
        }
        $this->assertNotNull($decision);
    }

    public function testOneIpEnumeratingManyOrdersIsStopped(): void
    {
        $gatekeeper = $this->gatekeeper();
        $blockedAt = null;
        for ($i = 1; $i <= 15; $i++) {
            $decision = $gatekeeper->evaluate($this->lookup(sprintf('%09d', $i)), 'frontend');
            if ($decision !== null) {
                $blockedAt ??= $i;
                $this->assertSame('RL-ORDER_LOOKUP', $decision->ruleId);
            }
        }
        $this->assertSame(11, $blockedAt, 'attempt 11 from one IP is refused even though every order number differs');
    }

    public function testCustomerRetypingTheirDetailsIsNotBlocked(): void
    {
        $gatekeeper = $this->gatekeeper();
        for ($i = 1; $i <= 5; $i++) {
            $this->assertNull($gatekeeper->evaluate($this->lookup('000000777'), 'frontend'), 'attempt ' . $i);
        }
    }

    public function testOtherGuestOrderPagesShareTheSameCounters(): void
    {
        $gatekeeper = $this->gatekeeper();
        foreach (['view', 'printInvoice', 'invoice', 'shipment', 'creditmemo'] as $page) {
            $gatekeeper->evaluate($this->lookup('000000999', '/sales/guest/' . $page . '/'), 'frontend');
        }
        $decision = $gatekeeper->evaluate($this->lookup('000000999', '/sales/guest/printShipment/'), 'frontend');
        $this->assertNotNull($decision, 'switching pages does not reset the per-order counter');
    }
}
