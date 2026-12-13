<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity;

use ReliantUs\MageSentinelShield\Model\Config;
use Magento\Framework\App\ResourceConnection;

/**
 * Detects Magecart-style loaders in HTML stored in configuration, CMS and templates:
 * external scripts from non-allowlisted hosts, dynamic script injection, WebSocket exfiltration,
 * SVG onload loaders (Sansec, April 2026) and common obfuscation.
 */
class ScriptAnalyzer
{
    private const OBFUSCATION = [
        '/\batob\s*\(/i' => 'atob() decoding',
        '/String\.fromCharCode/i' => 'String.fromCharCode obfuscation',
        '/\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(\s*[\'"]/i' => 'dynamic code evaluation',
        '/new\s+WebSocket\s*\(|\bwss?:\/\//i' => 'WebSocket channel (common skimmer exfiltration)',
        '/createElement\s*\(\s*[\'"]script/i' => 'dynamic script injection',
        '/<svg\b[^>]*\bonload\s*=/i' => 'SVG onload loader',
        '/(?:\\\\x[0-9a-f]{2}){6,}/i' => 'hex-escaped string',
        '/\bunescape\s*\(|\bescape\s*\(\s*document/i' => 'unescape obfuscation',
        '/navigator\.sendBeacon|\bfetch\s*\(\s*[\'"]https?:\/\//i' => 'off-site beacon / fetch',
        '/(?:cc_?number|card_?number|cvv|cvc|expir)/i' => 'references payment card fields',
    ];

    /** @var string[]|null */
    private ?array $ownHosts = null;

    public function __construct(
        private readonly Config $config,
        private readonly ResourceConnection $resource,
        private readonly ReadConnection $readConnection
    ) {
    }

    /**
     * @return string[] human-readable findings
     */
    public function analyze(string $html): array
    {
        $findings = [];
        if (preg_match_all('#<script\b[^>]*\bsrc\s*=\s*["\']?\s*(?:https?:)?//([^/"\'\s>:]+)#i', $html, $m)) {
            foreach (array_unique(array_map('strtolower', $m[1])) as $host) {
                if (!$this->isAllowedHost($host)) {
                    $findings[] = 'external script from non-allowlisted host ' . $host;
                }
            }
        }
        $hasActiveContent = (bool)preg_match('/<script\b|\bon[a-z]+\s*=|javascript:/i', $html);
        foreach (self::OBFUSCATION as $pattern => $label) {
            if (preg_match($pattern, $html) === 1) {
                // Card-field references alone are normal in checkout copy; only flag inside active content.
                if ($label === 'references payment card fields' && !$hasActiveContent) {
                    continue;
                }
                $findings[] = $label;
            }
        }
        return $findings;
    }

    private function isAllowedHost(string $host): bool
    {
        foreach (array_merge($this->config->getScriptDomainAllowlist(), $this->getOwnHosts()) as $allowed) {
            if ($host === $allowed || str_ends_with($host, '.' . $allowed)) {
                return true;
            }
        }
        return false;
    }

    /** @return string[] */
    private function getOwnHosts(): array
    {
        if ($this->ownHosts === null) {
            $this->ownHosts = [];
            try {
                $connection = $this->readConnection->get();
                $urls = $connection->fetchCol(
                    $connection->select()
                        ->from($this->resource->getTableName('core_config_data'), ['value'])
                        ->where('path IN (?)', [
                            'web/unsecure/base_url', 'web/secure/base_url',
                            'web/unsecure/base_static_url', 'web/secure/base_static_url',
                            'web/unsecure/base_media_url', 'web/secure/base_media_url',
                        ])
                );
                foreach ($urls as $url) {
                    $host = strtolower((string)parse_url((string)$url, PHP_URL_HOST));
                    if ($host !== '') {
                        $this->ownHosts[] = $host;
                    }
                }
            } catch (\Throwable) {
                $this->ownHosts = [];
            }
        }
        return $this->ownHosts;
    }
}
