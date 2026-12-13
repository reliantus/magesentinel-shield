<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Model\BanManager;
use ReliantUs\MageSentinelShield\Model\Sanitizer;
use ReliantUs\MageSentinelShield\Test\Unit\Fixture\InMemoryStateStore;

class BanManagerTest extends TestCase
{
    public function testExpiredBansArePurgedInIndexOrderedBatchesUntilExhausted(): void
    {
        $counts = [3, 3, 1];
        $queries = [];
        $connection = $this->createStub(AdapterInterface::class);
        $connection->method('quoteIdentifier')->willReturnCallback(fn ($v) => '`' . $v . '`');
        $connection->method('query')->willReturnCallback(function ($sql, $bind) use (&$counts, &$queries) {
            $queries[] = [$sql, $bind];
            $statement = $this->createStub(\Zend_Db_Statement_Interface::class);
            $statement->method('rowCount')->willReturn(array_shift($counts));
            return $statement;
        });
        $resource = $this->createStub(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($connection);
        $resource->method('getTableName')->willReturnArgument(0);

        $manager = new BanManager($resource, new InMemoryStateStore(), new Sanitizer());

        $this->assertSame(7, $manager->purgeExpired(3, 0));
        $this->assertCount(3, $queries);
        $this->assertStringContainsString('WHERE expires_at <= ? ORDER BY expires_at LIMIT 3', $queries[0][0]);
        $this->assertMatchesRegularExpression('/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/', $queries[0][1][0]);
        $this->assertSame($queries[0][1], $queries[2][1], 'every batch uses the same cutoff');
    }
}
