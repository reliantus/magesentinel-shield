<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

use ReliantUs\MageSentinelShield\Model\Integrity\CheckInterface;
use ReliantUs\MageSentinelShield\Model\Integrity\ReadConnection;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;

abstract class AbstractDbCheck implements CheckInterface
{
    public function __construct(
        protected readonly ResourceConnection $resource,
        protected readonly ReadConnection $readConnection
    ) {
    }

    public function reportsNewItems(): bool
    {
        return true;
    }

    /** Read-only connection: the configured replica, or the default connection. */
    protected function connection(): AdapterInterface
    {
        return $this->readConnection->get();
    }

    protected function table(string $name): string
    {
        return $this->resource->getTableName($name);
    }

    protected function tableExists(string $name): bool
    {
        return $this->connection()->isTableExists($this->table($name));
    }
}
