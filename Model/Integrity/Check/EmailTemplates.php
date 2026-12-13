<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

/**
 * Customised e-mail templates are rendered by the template engine — the sink of CosmicSting/TrojanOrders/
 * StyleSmuggler chains. Changes are reported, and known directive gadgets are flagged.
 */
class EmailTemplates extends AbstractDbCheck
{
    private const GADGETS = '/\{\{[^}]*\b(?:getTemplateFilter|addAfterFilterCallback|setVariables|filter\s*\(|callback|'
        . 'system|exec|passthru|shell_exec|base64_decode)\b|\{\{\s*(?:css|inlinecss)\s+file\s*=\s*["\']?[^"\'}\s]*(?:\.\.|var\/|log|\.php)/i';

    public function getCode(): string
    {
        return 'email_templates';
    }

    public function getLabel(): string
    {
        return 'Custom e-mail templates';
    }

    public function run(): array
    {
        $connection = $this->connection();
        $items = [];
        $suspicious = [];
        foreach ($connection->fetchAll(
            $connection->select()->from($this->table('email_template'), ['template_id', 'template_code', 'template_text', 'template_styles'])
        ) as $row) {
            $content = (string)$row['template_text'] . "\n" . (string)$row['template_styles'];
            $label = sprintf('email_template #%s (%s)', $row['template_id'], $row['template_code']);
            $items['tpl:' . $row['template_id']] = ['hash' => hash('sha256', $content), 'label' => $label];
            if (preg_match(self::GADGETS, $content)) {
                $suspicious[] = $label . ': template directive gadget / unsafe css include';
            }
            if (preg_match('/<script\b/i', $content)) {
                $suspicious[] = $label . ': script tag in e-mail template';
            }
        }
        return ['items' => $items, 'suspicious' => $suspicious];
    }
}
