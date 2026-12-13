<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

use ReliantUs\MageSentinelShield\Model\Inspector\RequestInspector;
use ReliantUs\MageSentinelShield\Model\Inspector\SignatureLibrary;
use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\Area;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\State;
use Magento\Framework\ObjectManagerInterface;

/**
 * Per-request decision pipeline:
 *   allowlist -> admin IP fence -> active ban -> request firewall -> abuse/velocity limits -> campaign detection
 */
class Gatekeeper
{
    private const PROTECTED_AREAS = [Area::AREA_FRONTEND, Area::AREA_WEBAPI_REST, Area::AREA_WEBAPI_SOAP, Area::AREA_GRAPHQL];

    /** Buckets that also feed the site-wide (all IPs) distributed-attack detector. */
    private const CAMPAIGN_BUCKETS = ['login', 'payment', 'register', 'password_reset', 'coupon', 'order_lookup'];

    public function __construct(
        private readonly Config $config,
        private readonly State $appState,
        private readonly ClientIp $clientIp,
        private readonly IpMatcher $ipMatcher,
        private readonly BanManager $banManager,
        private readonly RequestInspector $inspector,
        private readonly EndpointClassifier $classifier,
        private readonly RateLimiter $rateLimiter,
        private readonly ThreatScore $threatScore,
        private readonly EventLogger $eventLogger,
        private readonly AlertNotifier $alertNotifier,
        private readonly ObjectManagerInterface $objectManager
    ) {
    }

    public function evaluate(HttpRequest $request, string $area): ?Decision
    {
        if (!$this->config->isEnabled()) {
            return null;
        }
        $ip = $this->clientIp->resolve($request);
        if ($this->ipMatcher->matchesAny($ip, $this->config->getIpAllowlist())) {
            return null;
        }
        $context = ['area' => $area];

        if ($area === Area::AREA_ADMINHTML) {
            $adminAllow = $this->config->getAdminIpAllowlist();
            if ($adminAllow && !$this->ipMatcher->matchesAny($ip, $adminAllow)) {
                $this->eventLogger->record('admin', 'ADM-IP', 'medium', 0, 'blocked', $ip, $request, $context);
                return $this->decide(404, 'ADM-IP');
            }
        }

        if ($this->banManager->isBanned($ip)) {
            $this->eventLogger->record('ban', 'BAN-HIT', 'low', 0, 'blocked', $ip, $request, $context);
            return $this->decide(403, 'BAN-HIT');
        }

        if (!in_array($area, self::PROTECTED_AREAS, true)) {
            return null;
        }

        $path = strtolower((string)parse_url((string)$request->getRequestUri(), PHP_URL_PATH));
        if ($this->config->isVersionDisclosureBlocked() && preg_match('#(?:^|/)magento_version/?$#', $path)) {
            $this->threatScore->add($ip, 2, 'version fingerprinting');
            return $this->decide(404, 'RCN-VER', true);
        }

        $trustedPrincipal = $this->isTrustedApiPrincipal($request, $area);

        // 1. Request firewall
        if ($this->config->isWafEnabled()) {
            // Admin users / integrations legitimately push CMS & product HTML with {{media}} / {{widget}} directives.
            $skip = $trustedPrincipal ? [SignatureLibrary::CATEGORY_TEMPLATE, SignatureLibrary::CATEGORY_XSS] : [];
            // Authenticated bulk API traffic (product imports etc.) gets a smaller inspection window.
            $maxBody = $trustedPrincipal ? $this->config->getTrustedMaxBodyBytes() : $this->config->getMaxBodyBytes();
            $inspection = $this->inspector->inspect($request, $maxBody, $skip);
            if ($inspection->hasMatches()) {
                $score = $inspection->getScore();
                $block = $score >= $this->config->getBlockScore();
                $ruleId = $inspection->getPrimaryRuleId();
                $this->eventLogger->record(
                    $inspection->getPrimaryCategory(),
                    $ruleId,
                    $block ? 'high' : 'low',
                    $score,
                    $block && !$this->config->isMonitorOnly() ? 'blocked' : 'detected',
                    $ip,
                    $request,
                    $context + ['matches' => array_map(
                        static fn ($m) => $m['id'] . '@' . $m['surface'],
                        $inspection->getMatches()
                    )]
                );
                $this->threatScore->add($ip, $score, 'signature ' . $ruleId);
                if ($block) {
                    return $this->decide(403, $ruleId);
                }
            }
        }

        // 2. Abuse / velocity controls (signature-less bot attacks)
        if ($this->config->isRateLimitEnabled() && !$trustedPrincipal) {
            $body = $this->readBody($request);
            $classification = $this->classifier->classify($request, $area, $body);

            foreach ($classification['signals'] as $signalId => $signalScore) {
                $this->eventLogger->record('api_abuse', $signalId, 'medium', $signalScore, 'detected', $ip, $request, $context);
                $this->threatScore->add($ip, $signalScore, 'api abuse ' . $signalId);
                if ($signalScore >= $this->config->getBlockScore()) {
                    return $this->decide(403, $signalId);
                }
            }

            $buckets = $classification['buckets'];
            $buckets['global'] = 1;
            foreach ($buckets as $bucket => $hits) {
                $decision = $this->limit($bucket, $ip, $hits, $ip, $request, $context);
                if ($decision) {
                    return $decision;
                }
                if (in_array($bucket, self::CAMPAIGN_BUCKETS, true)) {
                    $this->trackCampaign($bucket, $hits);
                }
            }
            if ($classification['account'] !== null && isset($buckets['login'])) {
                $decision = $this->limit('login_account', 'acct:' . $classification['account'], 1, $ip, $request, $context);
                if ($decision) {
                    return $decision;
                }
            }
            // Guest order lookup: the same order number attacked from many IPs (ZIP / last-name guessing).
            if ($classification['order'] !== null && isset($buckets['order_lookup'])) {
                $decision = $this->limit('order_lookup_order', 'order:' . $classification['order'], $buckets['order_lookup'], $ip, $request, $context);
                if ($decision) {
                    return $decision;
                }
            }
            if ($classification['cart'] !== null && isset($buckets['payment'])) {
                $decision = $this->limit('payment_cart', 'cart:' . $classification['cart'], 1, $ip, $request, $context);
                if ($decision) {
                    return $decision;
                }
            }
        }
        return null;
    }

    private function limit(string $bucket, string $subject, int $hits, string $ip, HttpRequest $request, array $context): ?Decision
    {
        [$limit, $period] = $this->config->getRateLimit($bucket);
        if ($limit <= 0) {
            return null;
        }
        $count = $this->rateLimiter->hit($bucket, $subject, $period, $hits);
        if ($count <= $limit) {
            return null;
        }
        $ruleId = 'RL-' . strtoupper($bucket);
        $this->eventLogger->record('rate_limit', $ruleId, 'medium', 5, 'throttled', $ip, $request, $context + [
            'bucket' => $bucket, 'count' => $count, 'limit' => $limit, 'period' => $period,
        ]);
        $this->threatScore->add($ip, 5, 'rate limit ' . $bucket);
        return $this->decide(429, $ruleId, false, $this->rateLimiter->retryAfter($period));
    }

    /**
     * Distributed attacks (residential proxy botnets, AI agent swarms) stay under per-IP limits.
     * Watching the site-wide rate of sensitive actions surfaces them.
     */
    private function trackCampaign(string $bucket, int $hits): void
    {
        $threshold = $this->config->getCampaignThreshold();
        if ($threshold <= 0) {
            return;
        }
        $window = $this->config->getCampaignWindow();
        $count = $this->rateLimiter->hit('campaign_' . $bucket, '*', $window, $hits);
        if ($count > $threshold && $count - $hits <= $threshold) {
            $this->alertNotifier->notify(
                'Possible distributed ' . $bucket . ' attack',
                sprintf(
                    "%d '%s' requests site-wide within %ds (threshold %d). This pattern matches credential stuffing / "
                    . "card testing from rotating IPs. Consider enabling CAPTCHA for this flow and reviewing var/log/magesentinel.log.",
                    $count, $bucket, $window, $threshold
                ),
                'campaign_' . $bucket
            );
        }
    }

    private function isTrustedApiPrincipal(HttpRequest $request, string $area): bool
    {
        if (!in_array($area, [Area::AREA_WEBAPI_REST, Area::AREA_WEBAPI_SOAP, Area::AREA_GRAPHQL], true)
            || !$request->getHeader('Authorization')) {
            return false;
        }
        try {
            /** @var UserContextInterface $userContext */
            $userContext = $this->objectManager->get(UserContextInterface::class);
            return in_array(
                (int)$userContext->getUserType(),
                [UserContextInterface::USER_TYPE_ADMIN, UserContextInterface::USER_TYPE_INTEGRATION],
                true
            );
        } catch (\Throwable) {
            return false;
        }
    }

    private function readBody(HttpRequest $request): string
    {
        if (in_array(strtoupper((string)$request->getMethod()), ['GET', 'HEAD', 'OPTIONS'], true)) {
            return '';
        }
        $body = (string)$request->getContent();
        return strlen($body) > $this->config->getMaxBodyBytes() ? substr($body, 0, $this->config->getMaxBodyBytes()) : $body;
    }

    private function decide(int $status, string $ruleId, bool $alwaysEnforce = false, int $retryAfter = 0): ?Decision
    {
        if ($this->config->isMonitorOnly() && !$alwaysEnforce && $ruleId !== 'BAN-HIT') {
            return null;
        }
        return new Decision($status, $ruleId, bin2hex(random_bytes(6)), $retryAfter);
    }

    public function getAreaCode(): string
    {
        try {
            return (string)$this->appState->getAreaCode();
        } catch (\Throwable) {
            return '';
        }
    }
}
