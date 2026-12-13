<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model;

use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\EventLogger;
use ReliantUs\MageSentinelShield\Model\Sanitizer;
use ReliantUs\MageSentinelShield\Test\Unit\Fixture\InMemoryStateStore;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;

class EventLoggerTest extends TestCase
{
    private InMemoryStateStore $store;
    private array $inserted = [];
    private int $fileLogged = 0;
    private AdapterInterface $connection;

    protected function setUp(): void
    {
        $this->store = new InMemoryStateStore();
        $this->connection = $this->createStub(AdapterInterface::class);
        $this->connection->method('insert')->willReturnCallback(function ($table, $row) {
            $this->inserted[] = $row;
            return 1;
        });
        $this->connection->method('quoteIdentifier')->willReturnCallback(fn ($v) => '`' . $v . '`');
    }

    public function testDistributedFloodIsCappedButStillLoggedToFile(): void
    {
        $logger = $this->logger(cap: 5);
        for ($i = 1; $i <= 20; $i++) {
            $logger->record('rate_limit', 'RL-LOGIN', 'medium', 5, 'throttled', '198.51.100.' . $i);
        }
        $this->assertCount(5, $this->inserted, 'only the cap reaches the database');
        $this->assertSame(20, $this->fileLogged, 'every event still reaches the log file');
        $minute = intdiv(time(), 60);
        $this->assertSame('15', $this->store->get('evsup_' . $minute));
    }

    public function testSummaryRowIsWrittenOnceForSuppressedMinute(): void
    {
        $logger = $this->logger(cap: 5);
        $minute = intdiv(time(), 60);
        $this->store->set('evsup_' . ($minute - 1), '42', 600);
        $this->assertSame(1, $logger->flushSuppressed($minute));
        $this->assertSame(0, $logger->flushSuppressed($minute), 'summary is not duplicated');
        $row = $this->inserted[0];
        $this->assertSame(EventLogger::RULE_SUPPRESSED, $row['rule_id']);
        $this->assertSame(42, json_decode($row['details'], true)['suppressed']);
    }

    public function testFirstEventOfNewMinuteSummarisesPreviousOverflow(): void
    {
        $minute = intdiv(time(), 60);
        $this->store->set('evsup_' . ($minute - 2), '7', 600);
        $this->logger(cap: 5)->record('waf', 'SQL-001', 'high', 10, 'blocked', '203.0.113.9');
        $this->assertSame([EventLogger::RULE_SUPPRESSED, 'SQL-001'], array_column($this->inserted, 'rule_id'));
    }

    public function testDuplicateEventsAreDeduplicated(): void
    {
        $logger = $this->logger(cap: 0);
        for ($i = 0; $i < 10; $i++) {
            $logger->record('waf', 'SQL-001', 'high', 10, 'blocked', '203.0.113.9');
        }
        $this->assertCount(1, $this->inserted);
        $this->assertSame(1, $this->fileLogged);
    }

    public function testZeroCapMeansUnlimited(): void
    {
        $logger = $this->logger(cap: 0);
        for ($i = 1; $i <= 50; $i++) {
            $logger->record('rate_limit', 'RL-LOGIN', 'medium', 5, 'throttled', '198.51.100.' . $i);
        }
        $this->assertCount(50, $this->inserted);
    }

    public function testPurgeDeletesInBatchesUntilDone(): void
    {
        $counts = [3, 3, 1];
        $queries = [];
        $this->connection->method('query')->willReturnCallback(function ($sql, $bind) use (&$counts, &$queries) {
            $queries[] = [$sql, $bind];
            $statement = $this->createStub(\Zend_Db_Statement_Interface::class);
            $statement->method('rowCount')->willReturn(array_shift($counts));
            return $statement;
        });
        $this->assertSame(7, $this->logger(cap: 0)->purgeOlderThan(30, 3, 0));
        $this->assertCount(3, $queries);
        $this->assertStringContainsString('ORDER BY created_at LIMIT 3', $queries[0][0]);
        $this->assertMatchesRegularExpression('/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/', $queries[0][1][0]);
    }

    private function logger(int $cap): EventLogger
    {
        $resource = $this->createStub(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($this->connection);
        $resource->method('getTableName')->willReturnArgument(0);
        $config = $this->createStub(Config::class);
        $config->method('getMaxDbEventsPerMinute')->willReturn($cap);
        $fileLogger = $this->createStub(LoggerInterface::class);
        $fileLogger->method('warning')->willReturnCallback(function () {
            $this->fileLogged++;
        });
        return new EventLogger($resource, $this->store, $config, new Sanitizer(), $fileLogger);
    }
}
