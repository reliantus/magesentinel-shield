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

    /** How many times an encoded blob may itself contain another encoded blob. */
    private const MAX_BLOB_DEPTH = 2;
    private const MAX_BLOBS = 32;
    private const MAX_BLOB_TOKEN = 131072;
    private const MAX_BLOB_DECODED = 262144;

    public function normalize(string $input, int $depth = 0): string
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
        $result = $collapsed ?? (preg_replace('/\s+/', ' ', $value) ?? $value);
        $blobs = $this->decodeBlobs($result, $depth);
        return $blobs === '' ? $result : $result . ' ' . $blobs;
    }

    /**
     * A serialized object or PHP payload wrapped in base64 / base64url / hex / gzip is identical to the
     * application that decodes it (cookies and API fields are routinely decoded before unserialize()), but
     * invisible to every signature. Decode each plausible token and return the readable text so it is scanned too.
     */
    private function decodeBlobs(string $value, int $depth): string
    {
        if ($depth >= self::MAX_BLOB_DEPTH || strlen($value) < 20
            || preg_match_all('/[A-Za-z0-9+\/_-]{20,}={0,2}/', $value, $matches) === 0) {
            return '';
        }
        $texts = [];
        $budget = self::MAX_BLOB_DECODED;
        foreach (array_slice($matches[0], 0, self::MAX_BLOBS) as $token) {
            $token = substr($token, 0, self::MAX_BLOB_TOKEN);
            $candidates = [];
            $b64 = base64_decode(strtr(rtrim($token, '='), '-_', '+/'), false);
            if (is_string($b64) && $b64 !== '') {
                $candidates[] = $b64;
            }
            if (strlen($token) % 2 === 0 && ctype_xdigit($token)) {
                $candidates[] = (string)hex2bin($token);
            }
            foreach ($candidates as $raw) {
                $raw = $this->inflate($raw);
                $budget -= strlen($raw);
                $text = preg_replace('/[^\x09\x0A\x0D\x20-\x7E]/', ' ', $raw) ?? '';
                if (preg_match('/[\x20-\x7E]{4,}/', $text) === 1) {
                    $texts[] = $this->normalize($text, $depth + 1);
                }
            }
            if ($budget <= 0) {
                break;
            }
        }
        return implode(' ', $texts);
    }

    private function inflate(string $raw): string
    {
        if (str_starts_with($raw, "\x1f\x8b")) {
            $out = @gzdecode($raw, self::MAX_BLOB_DECODED);
        } elseif (strlen($raw) > 2 && $raw[0] === "\x78" && in_array($raw[1], ["\x01", "\x5e", "\x9c", "\xda"], true)) {
            $out = @gzuncompress($raw, self::MAX_BLOB_DECODED);
        } else {
            return $raw;
        }
        return is_string($out) ? $out : $raw;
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
        // JSON string escapes: a serialized object inside a JSON field reads O:8:\"stdClass\" on the wire
        $value = str_replace(['\\"', '\\/'], ['"', '/'], $value);
        // Octal escapes \074 (<) frequently used in PHP/JS obfuscation
        return preg_replace_callback(
            '/\\\\([0-3][0-7]{2})/',
            static fn (array $m): string => chr((int)octdec($m[1])),
            $value
        ) ?? $value;
    }
}
