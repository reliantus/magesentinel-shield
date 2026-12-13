<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity;

use ReliantUs\MageSentinelShield\Model\Config;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Psr\Log\LoggerInterface;

/**
 * Connection for the integrity scan's read-only queries. Set "Scan Database Connection" to a
 * db/connection name defined in app/etc/env.php (e.g. a read replica) to keep the hourly full-table
 * scans off the primary. Falls back to the default connection if the name is unknown or unreachable.
 * Baseline reads/writes always stay on the primary to avoid replica-lag false positives.
 */
class ReadConnection
{
    private ?AdapterInterface $connection = null;

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly Config $config,
        private readonly DeploymentConfig $deploymentConfig,
        private readonly LoggerInterface $logger
    ) {
    }

    public function get(): AdapterInterface
    {
        if ($this->connection !== null) {
            return $this->connection;
        }
        $name = $this->config->getIntegrityDbConnection();
        if ($name !== '' && $name !== ResourceConnection::DEFAULT_CONNECTION) {
            try {
                if (!$this->deploymentConfig->get('db/connection/' . $name)) {
                    throw new \RuntimeException(sprintf('db/connection/%s is not defined in env.php', $name));
                }
                $connection = $this->resource->getConnectionByName($name);
                $connection->fetchOne('SELECT 1');
                return $this->connection = $connection;
            } catch (\Throwable $e) {
                $this->logger->warning('magesentinel_shield: scan connection "' . $name . '" unavailable, using default: ' . $e->getMessage());
            }
        }
        return $this->connection = $this->resource->getConnection();
    }
}
