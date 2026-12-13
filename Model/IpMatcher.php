<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

/**
 * IPv4 / IPv6 address and CIDR matching.
 */
class IpMatcher
{
    public function isValid(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP) !== false;
    }

    /**
     * @param string[] $ranges IPs or CIDR blocks
     */
    public function matchesAny(string $ip, array $ranges): bool
    {
        foreach ($ranges as $range) {
            if ($this->matches($ip, $range)) {
                return true;
            }
        }
        return false;
    }

    public function matches(string $ip, string $range): bool
    {
        $range = trim($range);
        if ($range === '') {
            return false;
        }
        $bits = null;
        if (str_contains($range, '/')) {
            [$range, $prefix] = explode('/', $range, 2);
            if (!ctype_digit($prefix)) {
                return false;
            }
            $bits = (int)$prefix;
        }
        $ipBin = @inet_pton($ip);
        $rangeBin = @inet_pton($range);
        if ($ipBin === false || $rangeBin === false || strlen($ipBin) !== strlen($rangeBin)) {
            return false;
        }
        $maxBits = strlen($ipBin) * 8;
        $bits = $bits === null ? $maxBits : min($bits, $maxBits);
        $fullBytes = intdiv($bits, 8);
        if (strncmp($ipBin, $rangeBin, $fullBytes) !== 0) {
            return false;
        }
        $remaining = $bits % 8;
        if ($remaining === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $remaining)) & 0xFF;
        return (ord($ipBin[$fullBytes]) & $mask) === (ord($rangeBin[$fullBytes]) & $mask);
    }
}
