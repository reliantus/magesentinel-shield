<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity;

use ReliantUs\MageSentinelShield\Model\AlertNotifier;
use ReliantUs\MageSentinelShield\Model\EventLogger;
use Magento\Framework\App\ResourceConnection;

/**
 * Runs integrity checks, diffs against the stored baseline, and alerts on drift or suspicious findings.
 */
class Scanner
{
    public const TABLE = 'magesentinel_baseline';
    private const SENTINEL = '__magesentinel_initialised__';

    /**
     * @param CheckInterface[] $checks
     */
    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly EventLogger $eventLogger,
        private readonly AlertNotifier $alertNotifier,
        private readonly array $checks = []
    ) {
    }

    /**
     * @return array<string, array{label:string, new:string[], changed:string[], removed:string[], suspicious:string[], error?:string, baselined?:bool}>
     */
    public function scan(bool $acceptBaseline = false, bool $alert = true): array
    {
        $report = [];
        foreach ($this->checks as $check) {
            $entry = ['label' => $check->getLabel(), 'new' => [], 'changed' => [], 'removed' => [], 'suspicious' => []];
            try {
                $result = $check->run();
                $entry['suspicious'] = $result['suspicious'];
                [$baseline, $initialised] = $this->loadBaseline($check->getCode());
                $current = [];
                foreach ($result['items'] as $key => $item) {
                    $current[sha1($key)] = $item;
                }
                if (!$initialised || $acceptBaseline) {
                    $entry['baselined'] = true;
                } else {
                    foreach ($current as $hash => $item) {
                        if (!isset($baseline[$hash])) {
                            if ($check->reportsNewItems()) {
                                $entry['new'][] = $item['label'];
                            }
                        } elseif ($baseline[$hash]['content_hash'] !== $item['hash']) {
                            $entry['changed'][] = $item['label'];
                        }
                    }
                    foreach ($baseline as $hash => $row) {
                        if (!isset($current[$hash])) {
                            $entry['removed'][] = (string)$row['item_label'];
                        }
                    }
                }
                $this->storeBaseline($check->getCode(), $current, $baseline);
            } catch (\Throwable $e) {
                $entry['error'] = $e->getMessage();
            }
            $report[$check->getCode()] = $entry;
        }
        if ($alert) {
            $this->alert($report);
        }
        return $report;
    }

    private function alert(array $report): void
    {
        $lines = [];
        $severity = 'medium';
        foreach ($report as $code => $entry) {
            foreach (['suspicious' => 'SUSPICIOUS', 'new' => 'NEW', 'changed' => 'CHANGED', 'removed' => 'REMOVED'] as $key => $tag) {
                foreach (array_slice($entry[$key], 0, 25) as $line) {
                    $lines[] = "[{$tag}] {$code}: {$line}";
                }
                if (count($entry[$key]) > 25) {
                    $lines[] = "[{$tag}] {$code}: … " . (count($entry[$key]) - 25) . ' more';
                }
            }
            if ($entry['suspicious']) {
                $severity = 'critical';
            }
        }
        if (!$lines) {
            return;
        }
        $this->eventLogger->record('integrity', 'INT-001', $severity, count($lines), 'detected', '-', null, ['findings' => $lines], false);
        $this->alertNotifier->notify(
            'Integrity scan: ' . count($lines) . ' finding(s)',
            implode("\n", $lines)
            . "\n\nIf a change was not made by your team, treat the store as compromised: take a forensic copy, "
            . "remove the artefact, rotate the encryption key and all credentials, and review admin users/integrations."
            . "\nAfter a legitimate deployment run: bin/magento magesentinel:scan --baseline",
            'integrity_' . sha1(implode("\n", $lines))
        );
    }

    /** @return array{0: array<string, array<string, mixed>>, 1: bool} [rows keyed by item_hash, initialised] */
    private function loadBaseline(string $code): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()->from($this->resource->getTableName(self::TABLE))->where('check_code = ?', $code)
        );
        $result = [];
        $initialised = false;
        foreach ($rows as $row) {
            if ($row['item_hash'] === sha1(self::SENTINEL)) {
                $initialised = true;
                continue;
            }
            $result[$row['item_hash']] = $row;
        }
        return [$result, $initialised];
    }

    /**
     * @param array<string, array{hash:string,label:string}> $current
     * @param array<string, array<string, mixed>> $baseline
     */
    private function storeBaseline(string $code, array $current, array $baseline): void
    {
        $connection = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::TABLE);
        $removed = array_diff_key($baseline, $current);
        if ($removed) {
            $connection->delete($table, ['check_code = ?' => $code, 'item_hash IN (?)' => array_keys($removed)]);
        }
        $rows = [[
            'check_code' => $code,
            'item_hash' => sha1(self::SENTINEL),
            'item_label' => self::SENTINEL,
            'content_hash' => '',
            'updated_at' => gmdate('Y-m-d H:i:s'),
        ]];
        foreach ($current as $hash => $item) {
            if (isset($baseline[$hash]) && $baseline[$hash]['content_hash'] === $item['hash']) {
                continue;
            }
            $rows[] = [
                'check_code' => $code,
                'item_hash' => $hash,
                'item_label' => mb_substr($item['label'], 0, 1000),
                'content_hash' => $item['hash'],
                'updated_at' => gmdate('Y-m-d H:i:s'),
            ];
        }
        foreach (array_chunk($rows, 500) as $chunk) {
            $connection->insertOnDuplicate($table, $chunk, ['item_label', 'content_hash', 'updated_at']);
        }
    }
}
