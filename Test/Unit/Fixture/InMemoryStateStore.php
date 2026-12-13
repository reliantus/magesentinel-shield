<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Fixture;

use ReliantUs\MageSentinelShield\Model\State\StateStoreInterface;

class InMemoryStateStore implements StateStoreInterface
{
    /** @var array<string, array{0:string,1:int}> */
    public array $data = [];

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
        return $this->data[$key][0] ?? null;
    }

    public function set(string $key, string $value, int $ttl): void
    {
        $this->data[$key] = [$value, $ttl];
    }

    public function delete(string $key): void
    {
        unset($this->data[$key]);
    }

    public function isAtomic(): bool
    {
        return true;
    }
}
