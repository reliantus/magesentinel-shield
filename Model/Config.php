<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Store\Model\ScopeInterface;
use Magento\Framework\Encryption\EncryptorInterface;

/**
 * Typed accessor for magesentinel_shield/* configuration (global scope only).
 */
class Config
{
    public const MODE_BLOCK = 'block';
    public const MODE_MONITOR = 'monitor';
    public const GUEST_ORDER_DEFAULT = 'default';
    public const GUEST_ORDER_EMAIL_LINK = 'email_link';

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly EncryptorInterface $encryptor
    ) {
    }

    public function isEnabled(): bool
    {
        return $this->flag('general/enabled');
    }

    public function isMonitorOnly(): bool
    {
        return $this->value('general/mode') === self::MODE_MONITOR;
    }

    /** @return string[] */
    public function getTrustedProxies(): array
    {
        return $this->csv('general/trusted_proxies');
    }

    public function getClientIpHeader(): string
    {
        return $this->value('general/client_ip_header') ?: 'X-Forwarded-For';
    }

    /** @return string[] */
    public function getIpAllowlist(): array
    {
        return $this->csv('general/ip_allowlist');
    }

    public function isWafEnabled(): bool
    {
        return $this->flag('waf/enabled');
    }

    public function getBlockScore(): int
    {
        return max(1, $this->int('waf/block_score', 10));
    }

    public function getMaxBodyBytes(): int
    {
        return max(1024, $this->int('waf/max_body_bytes', 1048576));
    }

    /**
     * Body bytes inspected for authenticated admin/integration API tokens (bulk imports). Head and tail are
     * inspected when larger. 0 skips the body for those callers (path, query and headers are still inspected).
     */
    public function getTrustedMaxBodyBytes(): int
    {
        return max(0, min($this->getMaxBodyBytes(), $this->int('waf/trusted_max_body_bytes', 65536)));
    }

    public function isVersionDisclosureBlocked(): bool
    {
        return $this->flag('waf/block_version_disclosure');
    }

    public function isRateLimitEnabled(): bool
    {
        return $this->flag('ratelimit/enabled');
    }

    /** @return array{0:int,1:int} [limit, period] — limit 0 means disabled */
    public function getRateLimit(string $bucket): array
    {
        return [
            max(0, $this->int('ratelimit/' . $bucket . '_limit', 0)),
            max(1, $this->int('ratelimit/' . $bucket . '_period', 60)),
        ];
    }

    public function isBanEnabled(): bool
    {
        return $this->flag('ban/enabled');
    }

    public function getBanThreshold(): int
    {
        return max(1, $this->int('ban/threshold', 50));
    }

    public function getBanWindow(): int
    {
        return max(60, $this->int('ban/window', 900));
    }

    public function getBanDuration(): int
    {
        return max(60, $this->int('ban/duration', 3600));
    }

    public function isUploadGuardEnabled(): bool
    {
        return $this->flag('upload/enabled');
    }

    /** @return string[] */
    public function getAllowedImageExtensions(): array
    {
        return array_map('strtolower', $this->csv('upload/allowed_image_extensions'))
            ?: ['jpg', 'jpeg', 'png', 'gif', 'webp'];
    }

    public function isReencodeUntrustedEnabled(): bool
    {
        return $this->flag('upload/reencode_untrusted');
    }

    public function getMaxMegapixels(): int
    {
        return max(1, $this->int('upload/max_megapixels', 16));
    }

    public function areHeadersEnabled(): bool
    {
        return $this->flag('headers/enabled');
    }

    public function isHstsEnabled(): bool
    {
        return $this->flag('headers/hsts');
    }

    public function getHstsMaxAge(): int
    {
        return max(0, $this->int('headers/hsts_max_age', 31536000));
    }

    public function getPermissionsPolicy(): string
    {
        return $this->value('headers/permissions_policy');
    }

    public function getReferrerPolicy(): string
    {
        return $this->value('headers/referrer_policy') ?: 'strict-origin-when-cross-origin';
    }

    /** @return string[] */
    public function getAdminIpAllowlist(): array
    {
        return $this->csv('admin/ip_allowlist');
    }

    public function isAdminNewIpAlertEnabled(): bool
    {
        return $this->flag('admin/alert_new_ip');
    }

    public function getFailedAdminLoginScore(): int
    {
        return max(0, $this->int('admin/failed_login_score', 5));
    }

    public function isIntegrityEnabled(): bool
    {
        return $this->flag('integrity/enabled');
    }

    /**
     * Optional db/connection name from env.php (e.g. a read replica) used by the integrity scan's reads.
     * Empty means the default connection.
     */
    public function getIntegrityDbConnection(): string
    {
        return $this->value('integrity/db_connection');
    }

    /** @return string[] */
    public function getScriptDomainAllowlist(): array
    {
        return array_map('strtolower', $this->csv('integrity/script_domain_allowlist'));
    }

    public function getAlertEmail(): string
    {
        return $this->value('alerts/email');
    }

    public function getWebhookUrl(): string
    {
        $raw = $this->value('alerts/webhook_url');
        if ($raw === '') {
            return '';
        }
        // Stored encrypted by the admin backend model; plain values (config:set) are accepted too.
        $decrypted = (string)$this->encryptor->decrypt($raw);
        $url = $decrypted !== '' ? $decrypted : $raw;
        return str_starts_with($url, 'https://') ? $url : '';
    }

    public function getCampaignThreshold(): int
    {
        return max(0, $this->int('alerts/campaign_threshold', 200));
    }

    public function getCampaignWindow(): int
    {
        return max(60, $this->int('alerts/campaign_window', 300));
    }

    /** True when guest order lookups send an emailed link instead of showing the order immediately. */
    public function isGuestOrderEmailLinkEnabled(): bool
    {
        return $this->storeValue('guest_orders/access_mode') === self::GUEST_ORDER_EMAIL_LINK;
    }

    /** Lifetime of the emailed guest order link, in minutes (5 to 1440). */
    public function getGuestOrderLinkMinutes(): int
    {
        $minutes = $this->storeValue('guest_orders/link_minutes');
        return min(1440, max(5, is_numeric($minutes) ? (int)$minutes : 30));
    }

    /** Site-wide cap on security events written to the database per minute. 0 = unlimited. */
    public function getMaxDbEventsPerMinute(): int
    {
        return max(0, $this->int('retention/max_db_events_per_minute', 300));
    }

    public function getEventRetentionDays(): int
    {
        return max(1, $this->int('retention/event_days', 30));
    }

    /** Settings that can differ per website/store view (everything else is global). */
    private function storeValue(string $path): string
    {
        return trim((string)$this->scopeConfig->getValue('magesentinel_shield/' . $path, ScopeInterface::SCOPE_STORE));
    }

    private function value(string $path): string
    {
        return trim((string)$this->scopeConfig->getValue('magesentinel_shield/' . $path));
    }

    private function flag(string $path): bool
    {
        return $this->scopeConfig->isSetFlag('magesentinel_shield/' . $path);
    }

    private function int(string $path, int $default): int
    {
        $value = $this->value($path);
        return is_numeric($value) ? (int)$value : $default;
    }

    /** @return string[] */
    private function csv(string $path): array
    {
        $parts = preg_split('/[\s,;]+/', $this->value($path)) ?: [];
        return array_values(array_filter(array_map('trim', $parts), static fn ($v) => $v !== ''));
    }
}
