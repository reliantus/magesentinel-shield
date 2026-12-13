<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

use ReliantUs\MageSentinelShield\Model\State\StateStoreInterface;

/**
 * Accumulates evidence per client IP. Individually "low and slow" probes — the pattern used by
 * AI agents that deliberately stay under per-request WAF thresholds — add up to a ban.
 */
class ThreatScore
{
    public function __construct(
        private readonly StateStoreInterface $store,
        private readonly Config $config,
        private readonly BanManager $banManager,
        private readonly EventLogger $eventLogger,
        private readonly AlertNotifier $alertNotifier
    ) {
    }

    /**
     * @return bool true when this call caused a ban
     */
    public function add(string $ip, int $points, string $reason): bool
    {
        if ($points <= 0 || !$this->config->isBanEnabled() || $ip === '0.0.0.0') {
            return false;
        }
        $key = 'ts_' . sha1($ip);
        $score = $this->store->increment($key, $points, $this->config->getBanWindow());

        if ($score < $this->config->getBanThreshold() || $this->banManager->isBanned($ip)) {
            return false;
        }
        if ($this->config->isMonitorOnly()) {
            $this->eventLogger->record('ban', 'BAN-MONITOR', 'high', $score, 'would_ban', $ip, null, ['reason' => $reason]);
            return false;
        }
        $duration = $this->config->getBanDuration();
        $this->banManager->ban($ip, $duration, $reason, $score);
        $this->store->delete($key);
        $this->eventLogger->record('ban', 'BAN-001', 'high', $score, 'banned', $ip, null, [
            'reason' => $reason,
            'duration' => $duration,
        ], false);
        $this->alertNotifier->notify(
            'IP banned: ' . $ip,
            sprintf("Threat score %d reached (threshold %d). Last trigger: %s. Ban duration: %ds.",
                $score, $this->config->getBanThreshold(), $reason, $duration),
            'ban_' . $ip,
            false
        );
        return true;
    }
}
