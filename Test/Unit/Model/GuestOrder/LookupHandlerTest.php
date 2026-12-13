<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model\GuestOrder;

use Magento\Framework\App\DeploymentConfig;
use Magento\Sales\Api\Data\OrderInterface;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\EventLogger;
use ReliantUs\MageSentinelShield\Model\GuestOrder\AccessMailer;
use ReliantUs\MageSentinelShield\Model\GuestOrder\AccessToken;
use ReliantUs\MageSentinelShield\Model\GuestOrder\DeferredRunnerInterface;
use ReliantUs\MageSentinelShield\Model\GuestOrder\LookupHandler;
use ReliantUs\MageSentinelShield\Model\GuestOrder\OrderFinder;
use ReliantUs\MageSentinelShield\Test\Unit\Fixture\InMemoryStateStore;

class LookupHandlerTest extends TestCase
{
    private const INPUT = ['order_id' => '000000123', 'lastname' => 'Smith', 'type' => 'zip', 'email' => '', 'zip' => '2000'];

    /** @var array<int, array{email: string, token: string, ttl: int}> */
    private array $sent = [];
    private int $deferred = 0;
    private int $logged = 0;
    private InMemoryStateStore $store;
    private AccessToken $tokens;

    private function handler(?OrderInterface $matched, bool $runImmediately = true): LookupHandler
    {
        $finder = $this->createStub(OrderFinder::class);
        $finder->method('findMatching')->willReturn($matched);

        $deployment = $this->createStub(DeploymentConfig::class);
        $deployment->method('get')->willReturn('test-crypt-key');
        $this->tokens = new AccessToken($deployment);

        $mailer = $this->createStub(AccessMailer::class);
        $mailer->method('send')->willReturnCallback(function ($order, $email, $token, $ttl) {
            $this->sent[] = ['email' => $email, 'token' => $token, 'ttl' => $ttl];
        });

        $runner = $this->createStub(DeferredRunnerInterface::class);
        $runner->method('run')->willReturnCallback(function (callable $job) use ($runImmediately) {
            $this->deferred++;
            if ($runImmediately) {
                $job();
            }
        });

        $config = $this->createStub(Config::class);
        $config->method('getGuestOrderLinkMinutes')->willReturn(30);

        $events = $this->createStub(EventLogger::class);
        $events->method('record')->willReturnCallback(function () {
            $this->logged++;
        });

        $this->store = new InMemoryStateStore();
        return new LookupHandler($finder, $this->tokens, $mailer, $runner, $this->store, $events, $config);
    }

    private function order(string $email = 'jane@example.com'): OrderInterface
    {
        $order = $this->createStub(OrderInterface::class);
        $order->method('getCustomerEmail')->willReturn($email);
        $order->method('getIncrementId')->willReturn('000000123');
        $order->method('getStoreId')->willReturn(2);
        return $order;
    }

    public function testMatchingOrderGetsALinkAtItsOwnAddress(): void
    {
        $handler = $this->handler($this->order());
        $this->assertTrue($handler->process(self::INPUT, '203.0.113.5'));
        $this->assertCount(1, $this->sent);
        $this->assertSame('jane@example.com', $this->sent[0]['email'], 'always the address on the order, never one typed by the visitor');
        $this->assertSame(30, $this->sent[0]['ttl']);
        $this->assertSame(['increment_id' => '000000123', 'store_id' => 2], $this->tokens->verify($this->sent[0]['token']));
        $this->assertSame(1, $this->logged);
    }

    public function testNonMatchingDetailsSendNothing(): void
    {
        $handler = $this->handler(null);
        $this->assertFalse($handler->process(self::INPUT, '203.0.113.5'));
        $this->assertSame([], $this->sent);
        $this->assertSame(0, $this->logged);
    }

    public function testSecondRequestWithinTheWindowIsNotEmailed(): void
    {
        $handler = $this->handler($this->order());
        $this->assertTrue($handler->process(self::INPUT, '203.0.113.5'));
        $this->assertFalse($handler->process(self::INPUT, '203.0.113.6'), 'mail-bombing a customer through the form is throttled');
        $this->assertCount(1, $this->sent);
    }

    public function testOrderWithAnInvalidEmailIsSkipped(): void
    {
        $handler = $this->handler($this->order('not-an-email'));
        $this->assertFalse($handler->process(self::INPUT, '203.0.113.5'));
        $this->assertSame([], $this->sent);
    }

    public function testScheduleDefersAllWorkAndRunsNothingInline(): void
    {
        $handler = $this->handler($this->order(), false);
        $handler->schedule(self::INPUT, '203.0.113.5');
        $this->assertSame(1, $this->deferred);
        $this->assertSame([], $this->sent, 'nothing is looked up or sent while the visitor is still waiting for the response');
        $this->assertSame([], $this->store->data);
    }
}
