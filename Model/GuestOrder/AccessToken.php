<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\GuestOrder;

use Magento\Framework\App\DeploymentConfig;

/**
 * Signed, expiring token that proves its holder received the email sent to an order's address.
 *
 * Stateless: "<base64url payload>.<base64url HMAC-SHA256>". The payload names the order and an expiry time.
 * The signing key is derived from the store's encryption key, so tokens cannot be forged without it.
 */
class AccessToken
{
    private const VERSION = 'v1';
    private const CONTEXT = 'magesentinel.guest_order_access.v1';

    public function __construct(private readonly DeploymentConfig $deploymentConfig)
    {
    }

    public function create(string $incrementId, int $storeId, int $ttlSeconds, ?int $now = null): string
    {
        if ($incrementId === '' || str_contains($incrementId, '|')) {
            throw new \InvalidArgumentException('Invalid order number for access token.');
        }
        $expires = ($now ?? time()) + max(60, $ttlSeconds);
        $payload = self::encode(implode('|', [self::VERSION, $incrementId, $storeId, $expires]));
        return $payload . '.' . self::encode($this->sign($payload));
    }

    /**
     * @return array{increment_id: string, store_id: int}|null null when forged, malformed or expired
     */
    public function verify(string $token, ?int $now = null): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 2 || $parts[0] === '' || $parts[1] === '' || strlen($token) > 512) {
            return null;
        }
        $signature = self::decode($parts[1]);
        if ($signature === null || !hash_equals($this->sign($parts[0]), $signature)) {
            return null;
        }
        $payload = self::decode($parts[0]);
        $fields = $payload === null ? [] : explode('|', $payload);
        if (count($fields) !== 4 || $fields[0] !== self::VERSION || !ctype_digit($fields[2]) || !ctype_digit($fields[3])) {
            return null;
        }
        if ((int)$fields[3] < ($now ?? time())) {
            return null;
        }
        return ['increment_id' => $fields[1], 'store_id' => (int)$fields[2]];
    }

    private function sign(string $payload): string
    {
        return hash_hmac('sha256', $payload, $this->key(), true);
    }

    private function key(): string
    {
        $keys = preg_split('/\s+/', trim((string)$this->deploymentConfig->get('crypt/key'))) ?: [];
        $latest = (string)end($keys);
        if ($latest === '') {
            throw new \RuntimeException('Encryption key is not configured.');
        }
        return hash_hmac('sha256', self::CONTEXT, $latest, true);
    }

    private static function encode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private static function decode(string $data): ?string
    {
        $decoded = base64_decode(strtr($data, '-_', '+/'), true);
        return $decoded === false ? null : $decoded;
    }
}
