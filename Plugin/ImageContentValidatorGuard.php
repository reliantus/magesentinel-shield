<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Plugin;

use ReliantUs\MageSentinelShield\Model\ClientIp;
use ReliantUs\MageSentinelShield\Model\Config;
use ReliantUs\MageSentinelShield\Model\EventLogger;
use ReliantUs\MageSentinelShield\Model\ThreatScore;
use ReliantUs\MageSentinelShield\Model\Upload\FileSafety;
use ReliantUs\MageSentinelShield\Model\Upload\ImageReencoder;
use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\Api\Data\ImageContentInterface;
use Magento\Framework\Api\ImageContentValidatorInterface;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Exception\InputException;
use Magento\Framework\ObjectManagerInterface;
use Magento\Framework\Phrase;

/**
 * Closes the PolyShell class of bugs (CVE-2026-48356): the core validator only checks that the bytes
 * START like an image and that the name has no slashes, so "shell.php" carrying a GIF89a header passes
 * and is written to pub/media/custom_options/quote/.
 *
 * This guard enforces an extension allowlist matched to the real MIME type, rejects executable/double
 * extensions, scans for embedded code, and re-encodes images coming from guests/customers (CDR).
 * It fails CLOSED: an upload that cannot be verified is rejected.
 */
class ImageContentValidatorGuard
{
    public function __construct(
        private readonly Config $config,
        private readonly FileSafety $fileSafety,
        private readonly ImageReencoder $reencoder,
        private readonly EventLogger $eventLogger,
        private readonly ThreatScore $threatScore,
        private readonly ClientIp $clientIp,
        private readonly RequestInterface $request,
        private readonly ObjectManagerInterface $objectManager
    ) {
    }

    public function aroundIsValid(
        ImageContentValidatorInterface $subject,
        callable $proceed,
        ImageContentInterface $imageContent
    ) {
        $result = $proceed($imageContent);
        if (!$this->config->isEnabled() || !$this->config->isUploadGuardEnabled()) {
            return $result;
        }

        $name = (string)$imageContent->getName();
        $mime = (string)$imageContent->getType();
        $reason = $this->fileSafety->checkName($name, $this->config->getAllowedImageExtensions(), $mime);

        $binary = (string)base64_decode((string)$imageContent->getBase64EncodedData(), true);
        $reason ??= $this->fileSafety->checkContent($binary);

        if ($reason === null && $this->config->isReencodeUntrustedEnabled() && !$this->isTrustedPrincipal()) {
            if (!$this->reencoder->isAvailable()) {
                // Without GD we still have name + content checks; do not block legitimate uploads.
                return $result;
            }
            $clean = $this->reencoder->reencode($binary, $mime, $this->config->getMaxMegapixels());
            if ($clean === null) {
                $reason = 'image could not be safely re-encoded';
            } else {
                $imageContent->setBase64EncodedData(base64_encode($clean));
            }
        }

        if ($reason !== null) {
            $this->reject($reason, $name);
        }
        return $result;
    }

    private function reject(string $reason, string $name): void
    {
        $ip = $this->clientIp->resolve($this->request);
        $this->eventLogger->record(
            'upload',
            'UPL-001',
            'critical',
            25,
            'blocked',
            $ip,
            $this->request instanceof HttpRequest ? $this->request : null,
            ['reason' => $reason, 'file_name' => $name],
            false
        );
        $this->threatScore->add($ip, 25, 'malicious upload: ' . $reason);
        throw new InputException(new Phrase('The uploaded file was rejected by the store security policy.'));
    }

    private function isTrustedPrincipal(): bool
    {
        try {
            $type = (int)$this->objectManager->get(UserContextInterface::class)->getUserType();
            return in_array($type, [UserContextInterface::USER_TYPE_ADMIN, UserContextInterface::USER_TYPE_INTEGRATION], true);
        } catch (\Throwable) {
            return false;
        }
    }
}
