<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

use Magento\Framework\App\RequestInterface;

/**
 * Resolves the real client IP. A forwarding header is honoured ONLY when the TCP peer is a trusted proxy,
 * so attackers cannot spoof X-Forwarded-For to dodge rate limits or bans (a common bot-evasion trick).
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
