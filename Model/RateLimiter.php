<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

use ReliantUs\MageSentinelShield\Model\State\StateStoreInterface;

/**
 * Fixed-window counters. Atomic on Redis/Valkey; best-effort on other cache backends.
 */
class RateLimiter
{
    public function __construct(private readonly StateStoreInterface $store)
    {
    }

    /**
     * Registers $cost hits and returns the resulting count for the current window.
     */
    public function hit(string $bucket, string $subject, int $period, int $cost = 1): int
    {
        return $this->store->increment($this->key($bucket, $subject, $period), max(1, $cost), $period + 5);
    }

    public function retryAfter(int $period): int
    {
        return max(1, $period - (time() % $period));
    }

    private function key(string $bucket, string $subject, int $period): string
    {
        $period = max(1, $period);
        return 'rl_' . preg_replace('/\W/', '_', strtolower($bucket)) . '_' . sha1($subject) . '_' . intdiv(time(), $period);
    }
}
