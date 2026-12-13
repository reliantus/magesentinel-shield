<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model;

use Magento\Framework\App\Request\Http as HttpRequest;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Model\ClientIp;
use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\IpMatcher;

class ClientIpTest extends TestCase
{
    private function request(string $remoteAddr, string $forwardedFor = ''): HttpRequest
    {
        $server = ['REMOTE_ADDR' => $remoteAddr, 'HTTP_X_FORWARDED_FOR' => $forwardedFor];
        $request = $this->createStub(HttpRequest::class);
        $request->method('getServer')->willReturnCallback(fn ($key = null) => $key === null ? $server : ($server[$key] ?? null));
        return $request;
    }

    private function clientIp(array $trustedProxies = []): ClientIp
    {
        $config = $this->createStub(Config::class);
        $config->method('getTrustedProxies')->willReturn($trustedProxies);
        $config->method('getClientIpHeader')->willReturn('X-Forwarded-For');
        return new ClientIp($config, new IpMatcher());
    }

    public function testIpv4AddressIsReturnedUnchanged(): void
    {
        $this->assertSame('203.0.113.42', $this->clientIp()->resolve($this->request('203.0.113.42')));
    }

    /**
     * A residential/mobile ISP routinely delegates a whole /64 to one customer, who can freely pick any
     * address inside it. Without collapsing to the /64 network, two addresses that are really the same
     * attacker resolve to two different rate-limit/ban identities.
     */
    public function testIpv6AddressesInTheSameSlash64AreCollapsedToOneIdentity(): void
    {
        $a = $this->clientIp()->resolve($this->request('2001:db8:1234:5678:aaaa:bbbb:cccc:0001'));
        $b = $this->clientIp()->resolve($this->request('2001:db8:1234:5678:1111:2222:3333:4444'));
        $this->assertSame($a, $b, 'two hosts in the same /64 must collapse to the same identity');
    }

    public function testIpv6AddressesInDifferentSlash64sStayDistinct(): void
    {
        $a = $this->clientIp()->resolve($this->request('2001:db8:1234:5678::1'));
        $b = $this->clientIp()->resolve($this->request('2001:db8:1234:9999::1'));
        $this->assertNotSame($a, $b);
    }

    public function testCollapsedIdentityIsAppliedAfterTrustedForwardingHeaderResolution(): void
    {
        $clientIp = $this->clientIp(['10.0.0.0/8']);
        $a = $clientIp->resolve($this->request('10.0.0.5', '2001:db8:1234:5678:aaaa::1'));
        $b = $clientIp->resolve($this->request('10.0.0.5', '2001:db8:1234:5678:bbbb::2'));
        $this->assertSame($a, $b);
    }
}
