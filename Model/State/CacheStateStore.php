<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\State;

use Magento\Framework\App\CacheInterface;

/**
 * Fallback store on Magento's configured cache backend, written through the low-level frontend so that
 * no tags are attached (the public cache API always adds the MAGE tag). Not atomic: concurrent bursts
 * can undercount slightly. Use Redis/Valkey in production.
 */
class CacheStateStore implements StateStoreInterface
{
    private const PREFIX = 'MSSHIELD_';

    /** @var object|null Zend_Cache_Core compatible frontend */
    private ?object $frontend = null;

    public function __construct(private readonly CacheInterface $cache)
    {
    }

    public function increment(string $key, int $by, int $ttl): int
    {
        $value = (int)$this->get($key) + $by;
        $this->set($key, (string)$value, $ttl);
        return $value;
    }

    public function add(string $key, string $value, int $ttl): bool
    {
        if ($this->get($key) !== null) {
            return false;
        }
        $this->set($key, $value, $ttl);
        return true;
    }

    public function get(string $key): ?string
    {
        $value = $this->frontend()->load($this->id($key));
        return ($value === false || $value === null) ? null : (string)$value;
    }

    public function set(string $key, string $value, int $ttl): void
    {
        $this->frontend()->save($value, $this->id($key), [], max(1, $ttl));
    }

    public function delete(string $key): void
    {
        $this->frontend()->remove($this->id($key));
    }

    public function isAtomic(): bool
    {
        return false;
    }

    private function id(string $key): string
    {
        return self::PREFIX . strtoupper(preg_replace('/[^a-zA-Z0-9_]/', '_', $key));
    }

    private function frontend(): object
    {
        return $this->frontend ??= $this->cache->getFrontend()->getLowLevelFrontend();
    }
}
