<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model\State;

use ReliantUs\MageSentinelShield\Model\State\CacheStateStore;
use ReliantUs\MageSentinelShield\Model\State\RedisOptionsResolver;
use ReliantUs\MageSentinelShield\Model\State\RedisStateStore;
use ReliantUs\MageSentinelShield\Model\State\StateStore;
use Magento\Framework\App\CacheInterface;
use Magento\Framework\Cache\FrontendInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

/** Minimal Redis double that honours the semantics of the two Lua scripts the store sends. */
class FakeRedisClient
{
    public array $data = [];
    public array $ttl = [];
    public bool $fail = false;

    public function eval(string $script, array $keys, array $args): int
    {
        $this->guard();
        $key = $keys[0];
        if (str_contains($script, 'INCRBY')) {
            $this->data[$key] = (int)($this->data[$key] ?? 0) + (int)$args[0];
            $this->ttl[$key] = (int)$args[1];
            return $this->data[$key];
        }
        if (str_contains($script, "'NX'")) {
            if (array_key_exists($key, $this->data)) {
                return 0;
            }
            $this->data[$key] = (string)$args[0];
            $this->ttl[$key] = (int)$args[1];
            return 1;
        }
        throw new \LogicException('unexpected script');
    }

    public function get(string $key): string|false
    {
        $this->guard();
        return array_key_exists($key, $this->data) ? (string)$this->data[$key] : false;
    }

    public function setex(string $key, int $ttl, string $value): bool
    {
        $this->guard();
        $this->data[$key] = $value;
        $this->ttl[$key] = $ttl;
        return true;
    }

    public function del(string $key): int
    {
        $this->guard();
        unset($this->data[$key], $this->ttl[$key]);
        return 1;
    }

    private function guard(): void
    {
        if ($this->fail) {
            throw new \RuntimeException('connection lost');
        }
    }
}

/** Records low-level cache calls so the test can prove no tags are written. */
class FakeLowLevelCache
{
    public array $data = [];
    public array $savedTags = [];

    public function load(string $id): string|false
    {
        return $this->data[$id] ?? false;
    }

    public function save(string $data, string $id, array $tags = [], $lifetime = false): bool
    {
        $this->data[$id] = $data;
        $this->savedTags[] = $tags;
        return true;
    }

    public function remove(string $id): bool
    {
        unset($this->data[$id]);
        return true;
    }
}

class StateStoreTest extends TestCase
{
    public function testRedisStoreIncrementsAtomicallyWithPrefixAndTtl(): void
    {
        $client = new FakeRedisClient();
        $store = new RedisStateStore($client, 'msshield:p1:');
        $this->assertSame(3, $store->increment('rl_login_x', 3, 305));
        $this->assertSame(4, $store->increment('rl_login_x', 1, 305));
        $this->assertSame(305, $client->ttl['msshield:p1:rl_login_x']);
        $this->assertTrue($store->add('ev_1', '1', 60));
        $this->assertFalse($store->add('ev_1', '1', 60));
        $store->set('ban_a', '123', 50);
        $this->assertSame('123', $store->get('ban_a'));
        $store->delete('ban_a');
        $this->assertNull($store->get('ban_a'));
        $this->assertTrue($store->isAtomic());
    }

    public function testCacheStoreWritesWithoutTags(): void
    {
        [$cache, $lowLevel] = $this->cacheWithLowLevel();
        $store = new CacheStateStore($cache);
        $this->assertSame(2, $store->increment('rl_login_x', 2, 300));
        $this->assertSame(3, $store->increment('rl_login_x', 1, 300));
        $this->assertTrue($store->add('ev_1', '1', 60));
        $this->assertFalse($store->add('ev_1', '1', 60));
        $this->assertNotEmpty($lowLevel->savedTags);
        foreach ($lowLevel->savedTags as $tags) {
            $this->assertSame([], $tags, 'state must not be written to the tag index');
        }
        $this->assertArrayHasKey('MSSHIELD_RL_LOGIN_X', $lowLevel->data);
        $this->assertFalse($store->isAtomic());
    }

    public function testUsesRedisWhenConfigured(): void
    {
        $client = new FakeRedisClient();
        $store = new StateStore($this->resolver(['server' => 'redis', 'prefix' => 'msshield:']), $this->cacheWithLowLevel()[0],
            $this->createStub(LoggerInterface::class), fn () => $client);
        $store->increment('k', 1, 10);
        $this->assertTrue($store->isAtomic());
        $this->assertSame(1, $client->data['msshield:k']);
    }

    public function testFallsBackToCacheWhenRedisUnreachable(): void
    {
        [$cache, $lowLevel] = $this->cacheWithLowLevel();
        $logger = $this->createStub(LoggerInterface::class);
        $store = new StateStore($this->resolver(['server' => 'redis', 'prefix' => 'msshield:']), $cache, $logger,
            fn () => throw new \RuntimeException('refused'));
        $this->assertSame(1, $store->increment('k', 1, 10));
        $this->assertFalse($store->isAtomic());
        $this->assertArrayHasKey('MSSHIELD_K', $lowLevel->data);
    }

    public function testDegradesMidRequestWhenRedisFails(): void
    {
        [$cache, $lowLevel] = $this->cacheWithLowLevel();
        $client = new FakeRedisClient();
        $store = new StateStore($this->resolver(['server' => 'redis', 'prefix' => 'msshield:']), $cache,
            $this->createStub(LoggerInterface::class), fn () => $client);
        $store->increment('k', 1, 10);
        $client->fail = true;
        $this->assertSame(1, $store->increment('k', 1, 10), 'retried on the cache store');
        $this->assertArrayHasKey('MSSHIELD_K', $lowLevel->data);
    }

    public function testUsesCacheWhenNoRedis(): void
    {
        $store = new StateStore($this->resolver(null), $this->cacheWithLowLevel()[0], $this->createStub(LoggerInterface::class),
            fn () => $this->fail('must not create a Redis client'));
        $this->assertFalse($store->isAtomic());
    }

    private function resolver(?array $options): RedisOptionsResolver
    {
        $resolver = $this->createStub(RedisOptionsResolver::class);
        $resolver->method('resolve')->willReturn($options);
        return $resolver;
    }

    /** @return array{0: CacheInterface, 1: FakeLowLevelCache} */
    private function cacheWithLowLevel(): array
    {
        $lowLevel = new FakeLowLevelCache();
        $frontend = $this->createStub(FrontendInterface::class);
        $frontend->method('getLowLevelFrontend')->willReturn($lowLevel);
        $cache = $this->createStub(CacheInterface::class);
        $cache->method('getFrontend')->willReturn($frontend);
        return [$cache, $lowLevel];
    }
}
