<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

use Magento\Framework\App\Filesystem\DirectoryList;

/**
 * A full attacker-installed module - its own controller, observer or crontab.xml job, reached through
 * Magento's normal routing rather than a bare file under pub/ - is invisible to every file-under-web-root
 * check (pub_entrypoints, media_executables) and to every DB-content check (admin_users, integrations,
 * config_scripts): nothing else here looks at *which modules are enabled* at all. This is exactly the kind
 * of "hidden way to regain access" that survives a core-file patch or a cleaned-up admin account, because
 * the module, not the original vulnerability, is the persistence mechanism.
 */
class EnabledModules extends AbstractFileCheck
{
    public function getCode(): string
    {
        return 'enabled_modules';
    }

    public function getLabel(): string
    {
        return 'Enabled modules';
    }

    public function run(): array
    {
        $path = $this->directoryList->getPath(DirectoryList::CONFIG) . '/config.php';
        if (!is_file($path)) {
            return ['items' => [], 'suspicious' => []];
        }
        $config = include $path;
        $modules = is_array($config) && is_array($config['modules'] ?? null) ? $config['modules'] : [];
        $items = [];
        foreach ($modules as $name => $enabled) {
            if ((int)$enabled === 1 && is_string($name)) {
                $items[$name] = ['hash' => 'enabled', 'label' => $name];
            }
        }
        return ['items' => $items, 'suspicious' => []];
    }
}
