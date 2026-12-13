<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model\State;

use ReliantUs\MageSentinelShield\Model\State\RedisOptionsResolver;
use Magento\Framework\App\DeploymentConfig;
use PHPUnit\Framework\TestCase;

class RedisOptionsResolverTest extends TestCase
{
    public function testReusesRedisCacheBackend(): void
    {
        $options = $this->resolve([
            'cache/frontend/default' => [
                'backend' => 'Magento\\Framework\\Cache\\Backend\\Redis',
                'backend_options' => ['server' => 'valkey', 'port' => '6380', 'database' => '2', 'password' => ''],
            ],
            'cache/frontend/default/id_prefix' => '40d_',
        ]);
        $this->assertSame('valkey', $options['server']);
        $this->assertSame(6380, $options['port']);
        $this->assertSame(2, $options['database']);
        $this->assertNull($options['password']);
        $this->assertSame('msshield:40d_:', $options['prefix']);
    }

    public function testReusesRedisRemoteBackendOfL2Cache(): void
    {
        $options = $this->resolve(['cache/frontend/default' => [
            'backend' => 'Magento\\Framework\\Cache\\Backend\\RemoteSynchronizedCache',
            'backend_options' => [
                'remote_backend' => 'Magento\\Framework\\Cache\\Backend\\Redis',
                'remote_backend_options' => ['server' => 'redis.internal', 'database' => 1],
            ],
        ]]);
        $this->assertSame('redis.internal', $options['server']);
        $this->assertSame(6379, $options['port']);
    }

    public function testExplicitServerWins(): void
    {
        $options = $this->resolve([
            'magesentinel_shield/state/redis' => ['server' => 'tls://state.example', 'port' => 6379, 'database' => 5],
            'cache/frontend/default' => ['backend' => 'Cm_Cache_Backend_Redis', 'backend_options' => ['server' => 'other']],
        ]);
        $this->assertSame('tls://state.example', $options['server']);
        $this->assertSame(5, $options['database']);
    }

    public function testNoRedisForFileCacheOrForcedCacheOrCluster(): void
    {
        $this->assertNull($this->resolve(['cache/frontend/default' => ['backend' => 'Cm_Cache_Backend_File']]));
        $this->assertNull($this->resolve([]));
        $this->assertNull($this->resolve([
            'magesentinel_shield/state/backend' => 'cache',
            'magesentinel_shield/state/redis' => ['server' => 'redis'],
        ]));
        $this->assertNull($this->resolve(['magesentinel_shield/state/redis' => ['server' => 'a:6379,b:6379']]));
    }

    private function resolve(array $config): ?array
    {
        $deployment = $this->createStub(DeploymentConfig::class);
        $deployment->method('get')->willReturnCallback(fn ($path) => $config[$path] ?? null);
        return (new RedisOptionsResolver($deployment))->resolve();
    }
}
