<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

use Magento\Framework\App\RequestInterface;

/**
 * Resolves the real client IP. A forwarding header is honoured ONLY when the TCP peer is a trusted proxy,
 * so attackers cannot spoof X-Forwarded-For to dodge rate limits or bans (a common bot-evasion trick).
 *
 * The identity returned for IPv6 is collapsed to its /64 network: a residential or mobile ISP routinely
 * delegates a whole /64 (sometimes /56 or larger) to a single customer, who can freely pick any of its
 * ~18 quintillion addresses for an outgoing connection (IPv6 privacy extensions do this automatically).
 * Without collapsing, every rate limit, threat score and ban this module has is keyed on the exact /128
 * address, so an attacker just changes the low 64 bits between requests to get a fresh identity each
 * time - for every bucket, at once. IPv4 addresses are returned unchanged: consumer ISPs do not delegate
 * a rotatable block to one customer the same way.
 */
class ClientIp
{
    private const UNKNOWN = '0.0.0.0';

    public function __construct(
        private readonly Config $config,
        private readonly IpMatcher $ipMatcher
    ) {
    }

    public function resolve(RequestInterface $request): string
    {
        return $this->collapseIdentity($this->resolveRaw($request));
    }

    private function resolveRaw(RequestInterface $request): string
    {
        $remote = trim((string)$this->server($request, 'REMOTE_ADDR'));
        if (!$this->ipMatcher->isValid($remote)) {
            return self::UNKNOWN;
        }
        $trusted = $this->config->getTrustedProxies();
        if (!$trusted || !$this->ipMatcher->matchesAny($remote, $trusted)) {
            return $remote;
        }
        $headerKey = 'HTTP_' . strtoupper(str_replace('-', '_', $this->config->getClientIpHeader()));
        $header = (string)$this->server($request, $headerKey);
        if ($header === '') {
            return $remote;
        }
        // Walk right-to-left: the right-most entry not belonging to a trusted proxy is the client.
        $hops = array_reverse(array_map('trim', explode(',', $header)));
        foreach ($hops as $hop) {
            $hop = $this->stripPort($hop);
            if (!$this->ipMatcher->isValid($hop)) {
                return $remote;
            }
            if (!$this->ipMatcher->matchesAny($hop, $trusted)) {
                return $hop;
            }
        }
        return $remote;
    }

    private function collapseIdentity(string $ip): string
    {
        $binary = @inet_pton($ip);
        if ($binary === false || strlen($binary) !== 16) {
            return $ip;
        }
        $network = substr($binary, 0, 8) . str_repeat("\0", 8);
        $collapsed = @inet_ntop($network);
        return $collapsed === false ? $ip : $collapsed;
    }

    private function stripPort(string $hop): string
    {
        if (preg_match('/^\[([0-9a-f:.]+)\](?::\d+)?$/i', $hop, $m)) {
            return $m[1];
        }
        if (substr_count($hop, ':') === 1) {
            return explode(':', $hop)[0];
        }
        return $hop;
    }

    private function server(RequestInterface $request, string $key): mixed
    {
        return method_exists($request, 'getServer') ? $request->getServer($key) : ($_SERVER[$key] ?? null);
    }
}
