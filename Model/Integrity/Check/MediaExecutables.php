<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

use ReliantUs\MageSentinelShield\Model\Upload\FileSafety;
use Magento\Framework\App\Filesystem\DirectoryList;

/**
 * Finds webshells and polyglots in web-reachable upload/static directories (PolyShell IOCs,
 * accesson.php-style droppers, rogue .htaccess files re-enabling PHP execution).
 */
class MediaExecutables extends AbstractFileCheck
{
    /** Upload directories whose files are content-scanned for embedded code. */
    private const HIGH_RISK_MEDIA = [
        'custom_options/', 'customer/', 'customer_address/', 'tmp/', 'import/', 'downloadable/', 'wysiwyg/',
        'sales/', 'theme_customization/', 'logo/', 'favicon/', 'email/',
    ];

    /** .htaccess files Magento ships (content is drift-tracked by CriticalFiles). */
    private const KNOWN_HTACCESS = [
        'pub/media/.htaccess', 'pub/media/customer/.htaccess', 'pub/media/customer_address/.htaccess',
        'pub/media/downloadable/.htaccess', 'pub/media/import/.htaccess', 'pub/media/custom_options/.htaccess',
        'pub/media/theme_customization/.htaccess', 'pub/static/.htaccess', 'pub/media/sitemap/.htaccess',
    ];

    public function __construct(DirectoryList $directoryList, private readonly FileSafety $fileSafety)
    {
        parent::__construct($directoryList);
    }

    public function getCode(): string
    {
        return 'media_executables';
    }

    public function getLabel(): string
    {
        return 'Executable / polyglot files in pub/media and pub/static';
    }

    public function run(): array
    {
        $suspicious = [];
        $media = $this->directoryList->getPath(DirectoryList::MEDIA);
        foreach ($this->files($media, ['catalog/product/cache/']) as $path) {
            $rel = $this->relative($path);
            $inMedia = ltrim(substr($path, strlen($media)), '/');
            $name = basename($path);
            if ($name === '.htaccess') {
                if (!in_array($rel, self::KNOWN_HTACCESS, true)) {
                    $suspicious[] = $rel . ': unexpected .htaccess (can re-enable script execution)';
                }
                continue;
            }
            if ($this->fileSafety->isExecutableExtension($name) || $this->fileSafety->hasServerExecutableSegment($name)
                || ($name[0] === '.' && $name !== '.gitignore')) {
                $suspicious[] = $rel . ': executable or hidden file in media';
                continue;
            }
            foreach (self::HIGH_RISK_MEDIA as $prefix) {
                if (str_starts_with($inMedia, $prefix)) {
                    $reason = $this->fileSafety->checkContent($this->sample($path));
                    if ($reason !== null) {
                        $suspicious[] = $rel . ': ' . $reason . ' (polyglot / webshell)';
                    }
                    break;
                }
            }
        }
        $static = $this->directoryList->getPath(DirectoryList::STATIC_VIEW);
        foreach ($this->files($static) as $path) {
            $rel = $this->relative($path);
            $name = basename($path);
            if ($name === '.htaccess' && !in_array($rel, self::KNOWN_HTACCESS, true)) {
                $suspicious[] = $rel . ': unexpected .htaccess in static';
            } elseif ($this->fileSafety->hasServerExecutableSegment($name) && $name !== '.htaccess') {
                $suspicious[] = $rel . ': executable file in static';
            }
        }
        return ['items' => [], 'suspicious' => $suspicious];
    }
}
