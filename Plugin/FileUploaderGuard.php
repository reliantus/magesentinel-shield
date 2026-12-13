<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Plugin;

use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\Upload\FileSafety;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\File\Uploader;

/**
 * Defence in depth for every multipart upload in the platform (admin and storefront):
 * an executable or server-config file name is never written, whatever the calling module allows.
 */
class FileUploaderGuard
{
    public function __construct(
        private readonly Config $config,
        private readonly FileSafety $fileSafety
    ) {
    }

    /**
     * @return array{0:string,1:?string}
     * @throws LocalizedException
     */
    public function beforeSave(Uploader $subject, $destinationFolder, $newFileName = null): array
    {
        if ($this->config->isEnabled() && $this->config->isUploadGuardEnabled()) {
            $extension = strtolower((string)$subject->getFileExtension());
            $target = $newFileName !== null ? basename((string)$newFileName) : '';
            if (in_array($extension, FileSafety::SERVER_EXECUTABLE_EXTENSIONS, true)
                || ($target !== '' && $this->fileSafety->hasServerExecutableSegment($target))) {
                throw new LocalizedException(__('The uploaded file was rejected by the store security policy.'));
            }
        }
        return [$destinationFolder, $newFileName];
    }
}
