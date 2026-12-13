<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\State;

/**
 * Short-lived security state: rate-limit counters, threat scores, ban expiries, de-duplication markers.
 *
 * Kept out of Magento's tagged cache on purpose: every tagged write is also recorded in the tag index
 * (one shared file with the file backend, a Redis set otherwise), which becomes a contention point
 * during an attack flood. Keys must contain only [a-z0-9_].
 */
interface StateStoreInterface
{
    /** Adds $by to the counter, (re)sets its lifetime to $ttl seconds and returns the new value. */
    public function increment(string $key, int $by, int $ttl): int;

    /** Stores the value only if the key does not exist yet. Returns true when this call stored it. */
    public function add(string $key, string $value, int $ttl): bool;

    public function get(string $key): ?string;

    public function set(string $key, string $value, int $ttl): void;

    public function delete(string $key): void;

    /** True when operations are atomic across concurrent requests. */
    public function isAtomic(): bool;
}
