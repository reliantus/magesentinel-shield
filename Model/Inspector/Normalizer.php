<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Inspector;

/**
 * Canonicalises untrusted input before signature matching.
 *
 * AI-assisted attackers mutate payloads (multi-layer URL encoding, JSON \u escapes, HTML entities,
 * full-width Unicode look-alikes, inline comments, null bytes) until a WAF rule stops matching.
 * Decoding every layer to a single canonical form defeats that mutation loop.
 */
class Normalizer
{
    private const MAX_DECODE_ROUNDS = 4;

    public function normalize(string $input): string
    {
        $value = $input;
        for ($round = 0; $round < self::MAX_DECODE_ROUNDS; $round++) {
            $before = $value;
            $value = rawurldecode($value);
            $value = $this->decodeEscapes($value);
            $value = html_entity_decode($value, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            if ($value === $before) {
                break;
            }
        }

        $value = str_replace("\0", '', $value);
        $value = function_exists('mb_scrub') ? mb_scrub($value, 'UTF-8') : $value;
        if (class_exists(\Normalizer::class)) {
            $nfkc = \Normalizer::normalize($value, \Normalizer::FORM_KC);
            if (is_string($nfkc)) {
                $value = $nfkc;
            }
        }
        // Strip inline comments used to split keywords: UNION/**/SELECT, {{/**/var ...}}
        $value = preg_replace('#/\*.*?\*/#s', ' ', $value) ?? $value;
        // Collapse all whitespace (incl. Unicode spaces) into one space.
        $collapsed = preg_replace('/[\s\x{00A0}\x{2000}-\x{200B}\x{3000}\x{FEFF}]+/u', ' ', $value);
        return $collapsed ?? (preg_replace('/\s+/', ' ', $value) ?? $value);
    }

    private function decodeEscapes(string $value): string
    {
        $value = preg_replace_callback(
            '/\\\\u\{?([0-9a-fA-F]{2,6})\}?/',
            static fn (array $m): string => mb_chr((int)hexdec($m[1]), 'UTF-8') ?: '',
            $value
        ) ?? $value;
        $value = preg_replace_callback(
            '/\\\\x([0-9a-fA-F]{2})/',
            static fn (array $m): string => chr((int)hexdec($m[1])),
            $value
        ) ?? $value;
        // Octal escapes \074 (<) frequently used in PHP/JS obfuscation
        return preg_replace_callback(
            '/\\\\([0-3][0-7]{2})/',
            static fn (array $m): string => chr((int)octdec($m[1])),
            $value
        ) ?? $value;
    }
}
