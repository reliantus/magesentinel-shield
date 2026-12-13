<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

/**
 * Hashes bootstrap, autoloader and web-server control files. Attackers patch these for persistence
 * (autoload_files backdoors, index.php skimmer injection, .htaccess handlers). Re-baseline after deploys.
 */
class CriticalFiles extends AbstractFileCheck
{
    private const FILES = [
        '.htaccess', '.user.ini', 'pub/.htaccess', 'pub/.user.ini', 'pub/index.php', 'pub/get.php', 'pub/static.php',
        'pub/health_check.php', 'pub/cron.php', 'pub/errors/processor.php', 'pub/errors/report.php',
        'pub/media/.htaccess', 'pub/media/custom_options/.htaccess', 'pub/media/customer/.htaccess',
        'pub/media/customer_address/.htaccess', 'pub/media/downloadable/.htaccess', 'pub/media/import/.htaccess',
        'pub/media/theme_customization/.htaccess', 'pub/static/.htaccess',
        'app/bootstrap.php', 'app/autoload.php', 'app/functions.php', 'app/etc/di.xml',
        'app/etc/NonComposerComponentRegistration.php', 'app/etc/registration_globlist.php', 'app/etc/vendor_path.php',
        'vendor/autoload.php', 'vendor/composer/autoload_real.php', 'vendor/composer/autoload_static.php',
        'vendor/composer/autoload_files.php', 'vendor/composer/autoload_psr4.php', 'vendor/composer/autoload_classmap.php',
        'vendor/magento/framework/App/Bootstrap.php', 'vendor/magento/framework/App/Http.php',
        'vendor/magento/module-email/Model/Template/Filter.php', 'vendor/magento/framework/Filter/Template.php',
        'vendor/magento/module-checkout/view/frontend/templates/onepage.phtml',
        'vendor/magento/module-theme/view/frontend/templates/html/footer.phtml',
        'vendor/magento/module-theme/view/frontend/templates/html/header.phtml',
    ];

    public function getCode(): string
    {
        return 'critical_files';
    }

    public function getLabel(): string
    {
        return 'Bootstrap / autoloader / web-server control files';
    }

    public function run(): array
    {
        $items = [];
        foreach (self::FILES as $rel) {
            $path = $this->root() . '/' . $rel;
            if (is_file($path)) {
                $items[$rel] = ['hash' => (string)hash_file('sha256', $path), 'label' => $rel];
            }
        }
        return ['items' => $items, 'suspicious' => []];
    }
}
