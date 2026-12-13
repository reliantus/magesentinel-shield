<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

use ReliantUs\MageSentinelShield\Model\Integrity\ScriptAnalyzer;
use ReliantUs\MageSentinelShield\Model\Integrity\ReadConnection;
use Magento\Framework\App\ResourceConnection;

/**
 * design/head/includes and design/footer/absolute_footer are the classic Magecart injection points:
 * whatever is stored there is printed on every page, including checkout.
 */
class ConfigScripts extends AbstractDbCheck
{
    private const WATCHED_PATHS = [
        'design/head/includes', 'design/footer/absolute_footer', 'design/head/default_description',
        'design/header/welcome', 'design/footer/copyright', 'design/head/default_title', 'design/head/title_prefix',
        'design/head/title_suffix', 'checkout/options/checkout_success_message',
    ];

    public function __construct(
        ResourceConnection $resource,
        ReadConnection $readConnection,
        private readonly ScriptAnalyzer $analyzer
    ) {
        parent::__construct($resource, $readConnection);
    }

    public function getCode(): string
    {
        return 'config_scripts';
    }

    public function getLabel(): string
    {
        return 'Scripts and directives stored in configuration';
    }

    public function run(): array
    {
        $connection = $this->connection();
        $select = $connection->select()
            ->from($this->table('core_config_data'), ['config_id', 'scope', 'scope_id', 'path', 'value'])
            ->where(
                'path IN (?) OR value LIKE \'%<script%\' OR value LIKE \'%{{%\' OR value LIKE \'%javascript:%\''
                . ' OR value LIKE \'%onload=%\' OR value LIKE \'%onerror=%\' OR value LIKE \'%atob(%\'',
                self::WATCHED_PATHS
            );
        $items = [];
        $suspicious = [];
        foreach ($connection->fetchAll($select) as $row) {
            $value = (string)$row['value'];
            if ($value === '') {
                continue;
            }
            $label = sprintf('%s [%s:%s]', $row['path'], $row['scope'], $row['scope_id']);
            $items[$row['scope'] . ':' . $row['scope_id'] . ':' . $row['path']] = [
                'hash' => hash('sha256', $value),
                'label' => $label,
            ];
            foreach ($this->analyzer->analyze($value) as $finding) {
                $suspicious[] = $label . ': ' . $finding;
            }
            if (preg_match('/\{\{\s*(?:var|block|template|layout)\b[^}]*(?:this\.|getTemplateFilter|filter|callback)/i', $value)) {
                $suspicious[] = $label . ': template directive gadget';
            }
        }
        return ['items' => $items, 'suspicious' => $suspicious];
    }
}
