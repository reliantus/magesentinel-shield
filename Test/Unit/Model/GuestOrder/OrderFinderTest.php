<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model\GuestOrder;

use Magento\Framework\Api\SearchCriteriaBuilder;
use Magento\Sales\Api\Data\OrderAddressInterface;
use Magento\Sales\Api\Data\OrderInterface;
use Magento\Sales\Api\OrderRepositoryInterface;
use Magento\Store\Model\StoreManagerInterface;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Model\GuestOrder\OrderFinder;

class OrderFinderTest extends TestCase
{
    private function finder(): OrderFinder
    {
        return new OrderFinder(
            $this->createStub(OrderRepositoryInterface::class),
            $this->createStub(SearchCriteriaBuilder::class),
            $this->createStub(StoreManagerInterface::class)
        );
    }

    private function order(?OrderAddressInterface $billing): OrderInterface
    {
        $order = $this->createStub(OrderInterface::class);
        $order->method('getBillingAddress')->willReturn($billing);
        return $order;
    }

    private function billing(string $last, string $email, string $zip): OrderAddressInterface
    {
        $address = $this->createStub(OrderAddressInterface::class);
        $address->method('getLastname')->willReturn($last);
        $address->method('getEmail')->willReturn($email);
        $address->method('getPostcode')->willReturn($zip);
        return $address;
    }

    public function testMatchesByEmailOrZipCaseInsensitively(): void
    {
        $order = $this->order($this->billing('Smith', 'Jane@Example.com', 'sw1a 1aa'));
        $f = $this->finder();
        $this->assertTrue($f->matches($order, ['lastname' => ' SMITH ', 'type' => 'email', 'email' => 'jane@example.COM', 'zip' => '']));
        $this->assertTrue($f->matches($order, ['lastname' => 'smith', 'type' => 'zip', 'email' => '', 'zip' => 'SW1A 1AA ']));
    }

    public function testWrongDetailsDoNotMatch(): void
    {
        $order = $this->order($this->billing('Smith', 'jane@example.com', '2000'));
        $f = $this->finder();
        $this->assertFalse($f->matches($order, ['lastname' => 'Jones', 'type' => 'zip', 'email' => '', 'zip' => '2000']));
        $this->assertFalse($f->matches($order, ['lastname' => 'Smith', 'type' => 'zip', 'email' => '', 'zip' => '2001']));
        $this->assertFalse($f->matches($order, ['lastname' => 'Smith', 'type' => 'email', 'email' => 'x@example.com', 'zip' => '2000']));
    }

    public function testTypeMustSelectTheFieldThatIsChecked(): void
    {
        $order = $this->order($this->billing('Smith', 'jane@example.com', '2000'));
        $f = $this->finder();
        $this->assertFalse($f->matches($order, ['lastname' => 'Smith', 'type' => 'zip', 'email' => 'jane@example.com', 'zip' => '9999']),
            'a right email does not rescue a wrong ZIP when ZIP was selected');
        $this->assertFalse($f->matches($order, ['lastname' => 'Smith', 'type' => 'anything', 'email' => 'jane@example.com', 'zip' => '2000']));
    }

    public function testOrderWithoutBillingAddressNeverMatches(): void
    {
        $this->assertFalse($this->finder()->matches($this->order(null), ['lastname' => '', 'type' => 'zip', 'email' => '', 'zip' => '']));
    }
}
