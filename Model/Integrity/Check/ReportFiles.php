<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

use Magento\Framework\App\Filesystem\DirectoryList;

/**
 * StyleSmuggler (CVE-2026-75650) stage 1 plants PHP inside a crash report under var/report/, which stage 2
 * later makes the template layer include. Stock reports are serialized data with no PHP open tag; patched
 * Magento prefixes them with an exit guard. A report carrying a live PHP tag is a planted payload, whether
 * or not the store has since been patched.
 */
class ReportFiles extends AbstractFileCheck
{
    private const EXIT_GUARD = '<?php exit; ?>';

    public function getCode(): string
    {
        return 'report_files';
    }

    public function getLabel(): string
    {
        return 'PHP payloads planted in var/report';
    }

    public function run(): array
    {
        $suspicious = [];
        $dir = $this->directoryList->getPath(DirectoryList::VAR_DIR) . '/report';
        foreach ($this->files($dir) as $path) {
            $content = $this->sample($path);
            if (str_starts_with($content, self::EXIT_GUARD)) {
                $content = substr($content, strlen(self::EXIT_GUARD));
            }
            if (preg_match('/<\?(?:php\b|=)/i', $content) === 1) {
                $suspicious[] = $this->relative($path) . ': PHP code inside a crash report (StyleSmuggler payload)';
            }
        }
        return ['items' => [], 'suspicious' => $suspicious];
    }
}
