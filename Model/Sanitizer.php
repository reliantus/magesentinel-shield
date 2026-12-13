<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

/**
 * Makes attacker-supplied strings inert before they are persisted to logs or the database.
 *
 * StyleSmuggler (CVE-2026-75650) and similar chains first WRITE a payload into a log file and later
 * INCLUDE that file. A security tool must never become the delivery vehicle, so every value we store
 * has PHP open tags, template directives and markup neutralised, and is length-bounded.
 */
class Sanitizer
{
    public function clean(mixed $value, int $maxLength = 512): string
    {
        if (!is_scalar($value) && $value !== null) {
            $value = json_encode($value, JSON_PARTIAL_OUTPUT_ON_ERROR | JSON_UNESCAPED_SLASHES) ?: '';
        }
        $value = (string)$value;
        if (function_exists('mb_scrub')) {
            $value = mb_scrub($value, 'UTF-8');
        }
        $value = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/', '', $value) ?? '';
        $value = strtr($value, [
            '<' => '&lt;',
            '>' => '&gt;',
            '{' => '&#123;',
            '}' => '&#125;',
            '`' => '&#96;',
        ]);
        if (mb_strlen($value) > $maxLength) {
            $value = mb_substr($value, 0, $maxLength) . '…';
        }
        return $value;
    }
}
