<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

use ReliantUs\MageSentinelShield\Model\State\StateStoreInterface;
use Magento\Framework\App\ResourceConnection;

/**
 * IP bans: database is the source of truth, the state store (Redis or cache) is the per-request fast path,
 * so checking a ban never queries the database.
 */
class BanManager
{
    public const TABLE = 'magesentinel_ban';
    private const CACHE_PREFIX = 'ban_';

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly StateStoreInterface $store,
        private readonly Sanitizer $sanitizer
    ) {
    }

    public function isBanned(string $ip): bool
    {
        $expires = $this->store->get($this->cacheKey($ip));
        return $expires !== null && (int)$expires > time();
    }

    public function ban(string $ip, int $durationSeconds, string $reason, int $score = 0): void
    {
        $expiresTs = time() + max(60, $durationSeconds);
        $connection = $this->resource->getConnection();
        $connection->insertOnDuplicate(
            $this->resource->getTableName(self::TABLE),
            [
                'ip' => $ip,
                'reason' => $this->sanitizer->clean($reason, 255),
                'score' => $score,
                'created_at' => gmdate('Y-m-d H:i:s'),
                'expires_at' => gmdate('Y-m-d H:i:s', $expiresTs),
            ],
            ['reason', 'score', 'created_at', 'expires_at']
        );
        $this->store->set($this->cacheKey($ip), (string)$expiresTs, $expiresTs - time());
    }

    public function unban(string $ip): void
    {
        $this->resource->getConnection()->delete(
            $this->resource->getTableName(self::TABLE),
            ['ip = ?' => $ip]
        );
        $this->store->delete($this->cacheKey($ip));
    }

    /** @return array<int, array<string, mixed>> */
    public function getActive(): array
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->resource->getTableName(self::TABLE))
            ->where('expires_at > ?', gmdate('Y-m-d H:i:s'))
            ->order('expires_at DESC');
        return $connection->fetchAll($select);
    }

    /**
     * Re-hydrates the cache (it may have been flushed) and purges expired rows. Run from cron.
     */
    public function sync(): int
    {
        $active = $this->getActive();
        foreach ($active as $row) {
            $expiresTs = strtotime($row['expires_at'] . ' UTC');
            if ($expiresTs > time()) {
                $this->store->set($this->cacheKey($row['ip']), (string)$expiresTs, $expiresTs - time());
            }
        }
        $this->resource->getConnection()->delete(
            $this->resource->getTableName(self::TABLE),
            ['expires_at <= ?' => gmdate('Y-m-d H:i:s')]
        );
        return count($active);
    }

    private function cacheKey(string $ip): string
    {
        return self::CACHE_PREFIX . sha1($ip);
    }
}
