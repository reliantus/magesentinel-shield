<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\State;

use Magento\Framework\App\DeploymentConfig;

/**
 * Works out which Redis/Valkey server (if any) holds security state, from app/etc/env.php:
 *
 *   'magesentinel_shield' => ['state' => [
 *       'backend' => 'auto',          // auto | redis | cache
 *       'redis'   => [ 'server' => '...', 'port' => 6379, 'database' => 3, 'password' => '...' ],  // optional
 *   ]]
 *
 * With backend=auto and no explicit server, the default cache frontend's Redis settings are reused
 * (including a Redis remote backend behind the L2 cache). Cluster and Sentinel setups need an
 * explicit 'redis' entry.
 */
class RedisOptionsResolver
{
    public function __construct(private readonly DeploymentConfig $deploymentConfig)
    {
    }

    /**
     * @return array{server:string,port:int,database:int,password:?string,username:?string,timeout:float,persistent:string,prefix:string}|null
     */
    public function resolve(): ?array
    {
        $backend = strtolower((string)($this->get('magesentinel_shield/state/backend') ?? 'auto'));
        if ($backend === 'cache') {
            return null;
        }
        $explicit = $this->get('magesentinel_shield/state/redis');
        $options = is_array($explicit) && !empty($explicit['server']) ? $explicit : $this->fromCacheConfig();
        if ($options === null || empty($options['server'])) {
            return null;
        }
        $server = trim((string)$options['server']);
        if (str_contains($server, ',') || !empty($options['cluster']) || !empty($options['sentinel_master'])) {
            return null;
        }
        $idPrefix = (string)($this->get('cache/frontend/default/id_prefix') ?? '');
        return [
            'server' => $server,
            'port' => isset($options['port']) && $options['port'] !== '' ? (int)$options['port'] : 6379,
            'database' => (int)($options['database'] ?? 0),
            'password' => isset($options['password']) && $options['password'] !== '' ? (string)$options['password'] : null,
            'username' => isset($options['username']) && $options['username'] !== '' ? (string)$options['username'] : null,
            'timeout' => isset($options['timeout']) ? (float)$options['timeout'] : 1.0,
            'persistent' => (string)($options['persistent'] ?? ''),
            'prefix' => 'msshield:' . ($idPrefix !== '' ? preg_replace('/[^A-Za-z0-9_]/', '', $idPrefix) . ':' : ''),
        ];
    }

    private function fromCacheConfig(): ?array
    {
        $frontend = $this->get('cache/frontend/default');
        if (!is_array($frontend)) {
            return null;
        }
        if ($this->isRedis($frontend['backend'] ?? null)) {
            return is_array($frontend['backend_options'] ?? null) ? $frontend['backend_options'] : null;
        }
        if ($this->isRedis($frontend['backend_options']['remote_backend'] ?? null)) {
            $remote = $frontend['backend_options']['remote_backend_options'] ?? null;
            return is_array($remote) ? $remote : null;
        }
        return null;
    }

    private function isRedis(mixed $backend): bool
    {
        return is_string($backend) && stripos($backend, 'redis') !== false;
    }

    private function get(string $path): mixed
    {
        try {
            return $this->deploymentConfig->get($path);
        } catch (\Throwable) {
            return null;
        }
    }
}
