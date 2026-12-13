<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model;

use ReliantUs\MageSentinelShield\Model\IpMatcher;
use PHPUnit\Framework\TestCase;

class IpMatcherTest extends TestCase
{
    public function testMatching(): void
    {
        $m = new IpMatcher();
        $this->assertTrue($m->matches('10.1.2.3', '10.0.0.0/8'));
        $this->assertFalse($m->matches('11.1.2.3', '10.0.0.0/8'));
        $this->assertTrue($m->matches('172.31.255.1', '172.16.0.0/12'));
        $this->assertFalse($m->matches('172.32.0.1', '172.16.0.0/12'));
        $this->assertTrue($m->matches('203.0.113.7', '203.0.113.7'));
        $this->assertTrue($m->matches('2001:db8::1', '2001:db8::/32'));
        $this->assertFalse($m->matches('2001:db9::1', '2001:db8::/32'));
        $this->assertFalse($m->matches('10.0.0.1', '2001:db8::/32'));
        $this->assertFalse($m->matches('garbage', '10.0.0.0/8'));
        $this->assertTrue($m->matchesAny('192.168.1.5', ['10.0.0.0/8', '192.168.0.0/16']));
    }
}
