<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

/**
 * API integrations give long-lived tokens — a quiet persistence and data-exfiltration channel.
 */
class Integrations extends AbstractDbCheck
{
    public function getCode(): string
    {
        return 'integrations';
    }

    public function getLabel(): string
    {
        return 'API integrations';
    }

    public function run(): array
    {
        $items = [];
        if ($this->tableExists('integration')) {
            $connection = $this->connection();
            foreach ($connection->fetchAll($connection->select()->from($this->table('integration'))) as $row) {
                $items['integration:' . $row['integration_id']] = [
                    'hash' => hash('sha256', implode('|', [
                        $row['name'] ?? '', $row['email'] ?? '', $row['endpoint'] ?? '', $row['status'] ?? '',
                        $row['identity_link_url'] ?? '', $row['setup_type'] ?? '', $row['consumer_id'] ?? '',
                    ])),
                    'label' => sprintf('integration #%s "%s" status=%s', $row['integration_id'], $row['name'] ?? '', $row['status'] ?? ''),
                ];
            }
        }
        return ['items' => $items, 'suspicious' => []];
    }
}
