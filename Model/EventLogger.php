<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

use ReliantUs\MageSentinelShield\Model\State\StateStoreInterface;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\ResourceConnection;
use Psr\Log\LoggerInterface;

/**
 * Structured, sanitised security event trail: var/log/magesentinel.log + magesentinel_event table.
 *
 * Flood protection, so an attack cannot be turned into database load:
 *  - identical events (same IP, rule and action) are de-duplicated for 60 seconds;
 *  - a site-wide cap limits database inserts per minute. Events over the cap still go to the log file,
 *    and one summary row per minute records how many were kept out of the database.
 */
class EventLogger
{
    public const TABLE = 'magesentinel_event';
    public const RULE_SUPPRESSED = 'EVT-SUPPRESSED';
    private const DEDUPE_SECONDS = 60;
    /** How many past minutes are checked for un-summarised overflow. */
    private const SUMMARY_LOOKBACK_MINUTES = 15;
    private const PURGE_BATCH = 5000;
    private const PURGE_PAUSE_MICROSECONDS = 50000;

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly StateStoreInterface $store,
        private readonly Config $config,
        private readonly Sanitizer $sanitizer,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * @param array<string, mixed> $details
     */
    public function record(
        string $category,
        string $ruleId,
        string $severity,
        int $score,
        string $action,
        string $ip,
        ?HttpRequest $request = null,
        array $details = [],
        bool $dedupe = true,
        ?string $fingerprint = null
    ): void {
        try {
            if ($dedupe) {
                $dedupeKey = 'ev_' . sha1($ip . '|' . $ruleId . '|' . $action);
                if (!$this->store->add($dedupeKey, '1', self::DEDUPE_SECONDS)) {
                    return;
                }
            }
            $row = [
                'created_at' => gmdate('Y-m-d H:i:s'),
                'severity' => substr($severity, 0, 16),
                'category' => substr($category, 0, 64),
                'rule_id' => substr($ruleId, 0, 64),
                'client_ip' => substr($ip, 0, 45),
                'area' => '',
                'method' => $request ? substr((string)$request->getMethod(), 0, 10) : '',
                'uri' => $request ? $this->sanitizer->clean((string)$request->getRequestUri(), 1000) : '',
                'user_agent' => $request ? $this->sanitizer->clean((string)$request->getHeader('User-Agent'), 255) : '',
                'score' => $score,
                'action' => substr($action, 0, 16),
                'fingerprint' => $fingerprint ? substr($fingerprint, 0, 64) : null,
                'details' => $this->sanitizer->clean($details, 4000),
            ];
            if (isset($details['area']) && is_string($details['area'])) {
                $row['area'] = substr($details['area'], 0, 32);
            }
            $this->logger->warning('magesentinel_shield', $row);
            if ($this->reserveDatabaseSlot()) {
                $this->resource->getConnection()->insert($this->resource->getTableName(self::TABLE), $row);
            }
        } catch (\Throwable $e) {
            // Never let telemetry failures affect request handling.
            $this->logger->error('magesentinel_shield event logging failed: ' . $this->sanitizer->clean($e->getMessage()));
        }
    }

    /**
     * Writes one summary row for each recent minute in which events were kept out of the database.
     * Runs on the first event of every minute and from the ban-sync cron.
     *
     * @return int number of summary rows written
     */
    public function flushSuppressed(?int $currentMinute = null): int
    {
        $currentMinute ??= intdiv(time(), 60);
        $written = 0;
        try {
            for ($minute = $currentMinute - self::SUMMARY_LOOKBACK_MINUTES; $minute < $currentMinute; $minute++) {
                $count = (int)$this->store->get('evsup_' . $minute);
                if ($count <= 0 || !$this->store->add('evsum_' . $minute, '1', 3600)) {
                    continue;
                }
                $this->store->delete('evsup_' . $minute);
                $this->resource->getConnection()->insert($this->resource->getTableName(self::TABLE), [
                    'created_at' => gmdate('Y-m-d H:i:s', $minute * 60),
                    'severity' => 'high',
                    'category' => 'telemetry',
                    'rule_id' => self::RULE_SUPPRESSED,
                    'client_ip' => '-',
                    'area' => '',
                    'method' => '',
                    'uri' => '',
                    'user_agent' => '',
                    'score' => 0,
                    'action' => 'suppressed',
                    'fingerprint' => null,
                    'details' => (string)json_encode([
                        'suppressed' => $count,
                        'cap_per_minute' => $this->config->getMaxDbEventsPerMinute(),
                        'note' => 'Events over the cap were written to var/log/magesentinel.log only.',
                    ]),
                ]);
                $written++;
            }
        } catch (\Throwable $e) {
            $this->logger->error('magesentinel_shield suppressed-event summary failed: ' . $this->sanitizer->clean($e->getMessage()));
        }
        return $written;
    }

    /**
     * Site-wide insert budget. Distributed attacks spread across thousands of IPs bypass per-IP
     * de-duplication, so without this a botnet could drive hundreds of inserts per second.
     */
    private function reserveDatabaseSlot(): bool
    {
        $cap = $this->config->getMaxDbEventsPerMinute();
        if ($cap <= 0) {
            return true;
        }
        $minute = intdiv(time(), 60);
        $count = $this->store->increment('evdb_' . $minute, 1, 180);
        if ($count === 1) {
            $this->flushSuppressed($minute);
        }
        if ($count <= $cap) {
            return true;
        }
        $this->store->increment('evsup_' . $minute, 1, (self::SUMMARY_LOOKBACK_MINUTES + 5) * 60);
        return false;
    }

    public function countByFingerprint(string $category, string $fingerprint): int
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->resource->getTableName(self::TABLE), ['cnt' => new \Zend_Db_Expr('COUNT(*)')])
            ->where('category = ?', $category)
            ->where('fingerprint = ?', $fingerprint);
        return (int)$connection->fetchOne($select);
    }

    /** @return array<int, array<string, mixed>> */
    public function getRecent(int $limit = 50, ?string $ip = null): array
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->resource->getTableName(self::TABLE))
            ->order('event_id DESC')
            ->limit(max(1, $limit));
        if ($ip !== null) {
            $select->where('client_ip = ?', $ip);
        }
        return $connection->fetchAll($select);
    }

    /**
     * Deletes in small batches with a short pause between them, so a table bloated by an attack never
     * holds long locks or floods replication.
     *
     * ORDER BY must use the same index as the WHERE (created_at). Ordering by event_id made MariaDB 11.8 range-scan
     * created_at and filesort every matching row: ~20 s per batch on a 10M-row table instead of ~0.3 s.
     */
    public function purgeOlderThan(
        int $days,
        int $batchSize = self::PURGE_BATCH,
        int $pauseMicroseconds = self::PURGE_PAUSE_MICROSECONDS
    ): int {
        $connection = $this->resource->getConnection();
        $sql = sprintf(
            'DELETE FROM %s WHERE created_at < ? ORDER BY created_at LIMIT %d',
            $connection->quoteIdentifier($this->resource->getTableName(self::TABLE)),
            max(1, $batchSize)
        );
        $cutoff = gmdate('Y-m-d H:i:s', time() - max(1, $days) * 86400);
        $total = 0;
        do {
            $deleted = (int)$connection->query($sql, [$cutoff])->rowCount();
            $total += $deleted;
            if ($deleted >= $batchSize && $pauseMicroseconds > 0) {
                usleep($pauseMicroseconds);
            }
        } while ($deleted >= $batchSize);
        return $total;
    }
}
