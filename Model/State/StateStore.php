<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\State;

use Magento\Framework\App\CacheInterface;
use Psr\Log\LoggerInterface;

/**
 * Picks Redis/Valkey when available (atomic), otherwise the untagged cache store. If Redis fails
 * mid-request the store degrades to the cache backend for the rest of the request instead of failing.
 */
class StateStore implements StateStoreInterface
{
    private ?StateStoreInterface $backend = null;
    private static bool $failureLogged = false;

    /** @var callable|null test seam: fn(array $options): object */
    private $clientFactory;

    public function __construct(
        private readonly RedisOptionsResolver $optionsResolver,
        private readonly CacheInterface $cache,
        private readonly LoggerInterface $logger,
        ?callable $clientFactory = null
    ) {
        $this->clientFactory = $clientFactory;
    }

    public function increment(string $key, int $by, int $ttl): int
    {
        return $this->call(static fn (StateStoreInterface $s) => $s->increment($key, $by, $ttl));
    }

    public function add(string $key, string $value, int $ttl): bool
    {
        return $this->call(static fn (StateStoreInterface $s) => $s->add($key, $value, $ttl));
    }

    public function get(string $key): ?string
    {
        return $this->call(static fn (StateStoreInterface $s) => $s->get($key));
    }

    public function set(string $key, string $value, int $ttl): void
    {
        $this->call(static fn (StateStoreInterface $s) => $s->set($key, $value, $ttl));
    }

    public function delete(string $key): void
    {
        $this->call(static fn (StateStoreInterface $s) => $s->delete($key));
    }

    public function isAtomic(): bool
    {
        return $this->backend()->isAtomic();
    }

    private function call(callable $operation): mixed
    {
        $backend = $this->backend();
        try {
            return $operation($backend);
        } catch (\Throwable $e) {
            if (!$backend instanceof RedisStateStore) {
                throw $e;
            }
            $this->degrade($e);
            return $operation($this->backend);
        }
    }

    private function backend(): StateStoreInterface
    {
        if ($this->backend !== null) {
            return $this->backend;
        }
        $options = $this->optionsResolver->resolve();
        if ($options !== null) {
            try {
                $this->backend = new RedisStateStore($this->createClient($options), $options['prefix']);
                return $this->backend;
            } catch (\Throwable $e) {
                $this->degrade($e);
                return $this->backend;
            }
        }
        return $this->backend = new CacheStateStore($this->cache);
    }

    private function createClient(array $options): object
    {
        if ($this->clientFactory !== null) {
            return ($this->clientFactory)($options);
        }
        $client = new \Credis_Client(
            $options['server'],
            $options['port'],
            $options['timeout'],
            $options['persistent'],
            $options['database'],
            $options['password'],
            $options['username']
        );
        $client->setReadTimeout(max(1.0, $options['timeout']));
        $client->connect();
        return $client;
    }

    private function degrade(\Throwable $e): void
    {
        if (!self::$failureLogged) {
            self::$failureLogged = true;
            $this->logger->error('magesentinel_shield: Redis state store unavailable, using cache backend: ' . $e->getMessage());
        }
        $this->backend = new CacheStateStore($this->cache);
    }
}
