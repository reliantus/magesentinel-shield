<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

use ReliantUs\MageSentinelShield\Model\Integrity\ScriptAnalyzer;
use ReliantUs\MageSentinelShield\Model\Integrity\ReadConnection;
use Magento\Framework\App\ResourceConnection;

/**
 * Tracks CMS blocks/pages and layout updates that contain ACTIVE content (scripts, event handlers, iframes, SVG).
 * Plain content edits by merchandisers are ignored; script additions/changes are reported.
 */
class CmsActiveContent extends AbstractDbCheck
{
    private const ACTIVE_LIKE = [
        '%<script%', '%<iframe%', '%onload=%', '%onerror=%', '%atob(%', '%fromCharCode%', '%wss://%', '%<svg%',
        '%javascript:%', '%<object%', '%<embed%',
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
        return 'cms_active_content';
    }

    public function getLabel(): string
    {
        return 'CMS blocks/pages & layout updates with active content';
    }

    public function run(): array
    {
        $items = [];
        $suspicious = [];
        foreach (['cms_block' => 'block_id', 'cms_page' => 'page_id'] as $table => $idField) {
            $connection = $this->connection();
            $select = $connection->select()->from($this->table($table), [$idField, 'identifier', 'content']);
            $select->where(implode(' OR ', array_map(
                fn ($like) => $connection->quoteInto('content LIKE ?', $like),
                self::ACTIVE_LIKE
            )));
            foreach ($connection->fetchAll($select) as $row) {
                $label = sprintf('%s #%s (%s)', $table, $row[$idField], $row['identifier']);
                $items[$table . ':' . $row[$idField]] = ['hash' => hash('sha256', (string)$row['content']), 'label' => $label];
                foreach ($this->analyzer->analyze((string)$row['content']) as $finding) {
                    $suspicious[] = $label . ': ' . $finding;
                }
            }
        }
        if ($this->tableExists('layout_update')) {
            $connection = $this->connection();
            foreach ($connection->fetchAll(
                $connection->select()->from($this->table('layout_update'), ['layout_update_id', 'handle', 'xml'])
            ) as $row) {
                $label = sprintf('layout_update #%s (%s)', $row['layout_update_id'], $row['handle']);
                $items['layout:' . $row['layout_update_id']] = ['hash' => hash('sha256', (string)$row['xml']), 'label' => $label];
                if (preg_match('/<script|template\s*=\s*["\'][^"\']*\.\.|<argument[^>]*xsi:type="object"/i', (string)$row['xml'])) {
                    $suspicious[] = $label . ': script or object/template injection in layout XML';
                }
            }
        }
        return ['items' => $items, 'suspicious' => $suspicious];
    }
}
