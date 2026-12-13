<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

use Magento\Framework\App\Filesystem\DirectoryList;

/**
 * Only a handful of PHP entry points should ever be web-reachable. Anything else in pub/ (or the
 * project root) is a dropped backdoor until proven otherwise.
 */
class PubEntrypoints extends AbstractFileCheck
{
    private const ALLOWED = [
        'index.php', 'pub/index.php', 'pub/get.php', 'pub/static.php', 'pub/health_check.php', 'pub/cron.php',
        'pub/errors/404.php', 'pub/errors/503.php', 'pub/errors/noCache.php', 'pub/errors/processor.php',
        'pub/errors/processorFactory.php', 'pub/errors/report.php',
    ];

    public function getCode(): string
    {
        return 'pub_entrypoints';
    }

    public function getLabel(): string
    {
        return 'Unexpected PHP entry points in web root';
    }

    public function run(): array
    {
        $suspicious = [];
        $pub = $this->directoryList->getPath(DirectoryList::PUB);
        foreach ($this->files($pub, ['media/', 'static/']) as $path) {
            $rel = $this->relative($path);
            if (preg_match('/\.(?:php\d?|phtml|phar|pht|inc)$/i', $rel)
                && !in_array($rel, self::ALLOWED, true)
                && !preg_match('#^pub/errors/[\w-]+/[\w.-]+\.phtml$#', $rel)) {
                $suspicious[] = $rel . ': unexpected PHP file in web root';
            }
        }
        foreach (glob($this->root() . '/*.php') ?: [] as $path) {
            $rel = $this->relative($path);
            if (!in_array($rel, self::ALLOWED, true)) {
                $suspicious[] = $rel . ': unexpected PHP file in project root';
            }
        }
        return ['items' => [], 'suspicious' => $suspicious];
    }
}
