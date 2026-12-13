<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model;

use ReliantUs\MageSentinelShield\Model\RateLimiter;
use ReliantUs\MageSentinelShield\Test\Unit\Fixture\InMemoryStateStore;
use PHPUnit\Framework\TestCase;

class RateLimiterTest extends TestCase
{
    public function testCountsPerBucketAndSubject(): void
    {
        $store = new InMemoryStateStore();
        $limiter = new RateLimiter($store);
        $this->assertSame(1, $limiter->hit('login', '1.2.3.4', 300));
        $this->assertSame(4, $limiter->hit('login', '1.2.3.4', 300, 3), 'GraphQL batches count each operation');
        $this->assertSame(1, $limiter->hit('login', '5.6.7.8', 300));
        $this->assertSame(1, $limiter->hit('payment', '1.2.3.4', 300));
        foreach ($store->data as $key => [, $ttl]) {
            $this->assertMatchesRegularExpression('/^rl_[a-z_]+_[0-9a-f]{40}_\d+$/', $key);
            $this->assertSame(305, $ttl);
        }
    }
}
