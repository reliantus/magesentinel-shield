<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\State;

/**
 * Atomic store on Redis/Valkey. Counters use a server-side script so concurrent requests can never
 * read the same value and lose increments.
 */
class RedisStateStore implements StateStoreInterface
{
    private const SCRIPT_INCREMENT = <<<'LUA'
local v = redis.call('INCRBY', KEYS[1], ARGV[1])
redis.call('EXPIRE', KEYS[1], ARGV[2])
return v
LUA;

    private const SCRIPT_ADD = <<<'LUA'
if redis.call('SET', KEYS[1], ARGV[1], 'NX', 'EX', ARGV[2]) then return 1 end
return 0
LUA;

    /**
     * @param object $client \Credis_Client (or any client exposing eval/get/setex/del)
     */
    public function __construct(private readonly object $client, private readonly string $prefix = 'msshield:')
    {
    }

    public function increment(string $key, int $by, int $ttl): int
    {
        return (int)$this->client->eval(self::SCRIPT_INCREMENT, [$this->prefix . $key], [$by, max(1, $ttl)]);
    }

    public function add(string $key, string $value, int $ttl): bool
    {
        return (int)$this->client->eval(self::SCRIPT_ADD, [$this->prefix . $key], [$value, max(1, $ttl)]) === 1;
    }

    public function get(string $key): ?string
    {
        $value = $this->client->get($this->prefix . $key);
        return ($value === false || $value === null) ? null : (string)$value;
    }

    public function set(string $key, string $value, int $ttl): void
    {
        $this->client->setex($this->prefix . $key, max(1, $ttl), $value);
    }

    public function delete(string $key): void
    {
        $this->client->del($this->prefix . $key);
    }

    public function isAtomic(): bool
    {
        return true;
    }
}
