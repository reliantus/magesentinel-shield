<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Inspector;

use Magento\Framework\App\Request\Http as HttpRequest;

/**
 * Inspects every attacker-controllable surface of a request: path, query string, form fields,
 * raw REST/GraphQL bodies, request headers (header injection was a StyleSmuggler delivery channel)
 * and cookies (critical rule classes only).
 */
class RequestInspector
{
    private const SKIPPED_HEADERS = ['HTTP_COOKIE', 'HTTP_AUTHORIZATION', 'HTTP_X_MAGENTO_CACHE_ID'];

    public function __construct(
        private readonly Normalizer $normalizer,
        private readonly SignatureLibrary $signatures
    ) {
    }

    /**
     * @param string[] $skipCategories rule categories to ignore (e.g. for trusted admin integrations)
     */
    public function inspect(HttpRequest $request, int $maxBodyBytes, array $skipCategories = []): InspectionResult
    {
        return $this->inspectSurfaces($this->collectSurfaces($request, $maxBodyBytes), $skipCategories);
    }

    /**
     * @param array<int, array{0:string,1:string}> $surfaces list of [surface, raw value]
     * @param string[] $skipCategories
     */
    public function inspectSurfaces(array $surfaces, array $skipCategories = []): InspectionResult
    {
        $matches = [];
        $normalized = [];
        foreach ($surfaces as [$surface, $raw]) {
            if ($raw === '') {
                continue;
            }
            if ($surface === SignatureLibrary::SURFACE_QUERY) {
                // A query string is application/x-www-form-urlencoded: a literal '+' means a space, the
                // same as %20, and that is exactly how PHP decodes $_GET. Normalizer's rawurldecode()
                // leaves a literal '+' alone (correct for RFC 3986 generally), so a payload is identical
                // to the application either way, but a keyword signature needing real whitespace (\s+)
                // only matched one of the two: encode every space as '+' and "x' OR '1'='1" or "UNION
                // SELECT" slipped straight through. A literal '+' elsewhere (a JSON body, a header, a
                // path segment, a phone number) means a literal '+', so this is query-string only.
                $raw = str_replace('+', ' ', $raw);
            }
            $normalized[] = [$surface, $this->normalizer->normalize($raw)];
        }
        foreach ($this->signatures->getRules() as $rule) {
            if (isset($matches[$rule['id']]) || in_array($rule['category'], $skipCategories, true)) {
                continue;
            }
            foreach ($normalized as [$surface, $value]) {
                if (!in_array($surface, $rule['surfaces'], true)) {
                    continue;
                }
                if (preg_match($rule['pattern'], $value) === 1) {
                    $matches[$rule['id']] = [
                        'id' => $rule['id'],
                        'category' => $rule['category'],
                        'score' => $rule['score'],
                        'surface' => $surface,
                        'description' => $rule['description'],
                    ];
                    break;
                }
            }
        }
        return new InspectionResult(array_values($matches));
    }

    /**
     * @return array<int, array{0:string,1:string}>
     */
    public function collectSurfaces(HttpRequest $request, int $maxBodyBytes): array
    {
        $surfaces = [];
        $uri = (string)$request->getRequestUri();
        $surfaces[] = [SignatureLibrary::SURFACE_PATH, (string)parse_url($uri, PHP_URL_PATH)];
        $surfaces[] = [SignatureLibrary::SURFACE_QUERY, (string)$request->getServer('QUERY_STRING')];

        $post = $this->toArray($request->getPost());
        // Match the media type itself, never a substring of the header: "application/json; x=multipart/form-data"
        // is JSON to the application but contained the text that used to switch body inspection off.
        $mediaType = strtolower(trim(explode(';', (string)$request->getHeader('Content-Type'))[0]));
        $isMultipart = $mediaType === 'multipart/form-data';
        $isForm = $mediaType === 'application/x-www-form-urlencoded';
        $inspectBody = $maxBodyBytes > 0 && !$isMultipart
            && !in_array(strtoupper((string)$request->getMethod()), ['GET', 'HEAD', 'OPTIONS'], true);
        if ($post) {
            $surfaces[] = [SignatureLibrary::SURFACE_POST, $this->flatten($post)];
        }
        // PHP rewrites spaces and dots in form field NAMES to '_' (breaking \b / \s keyword rules), so a
        // payload carried in a field name only survives intact in the raw body. Scan it as well as $_POST.
        if ($inspectBody && (!$post || $isForm)) {
            foreach ($this->boundedBodyChunks((string)$request->getContent(), $maxBodyBytes) as $chunk) {
                $surfaces[] = [SignatureLibrary::SURFACE_BODY, $isForm ? str_replace('+', ' ', $chunk) : $chunk];
            }
        }

        $headers = [];
        foreach ($this->toArray($request->getServer()) as $key => $value) {
            if (is_string($key) && str_starts_with($key, 'HTTP_') && !in_array($key, self::SKIPPED_HEADERS, true)) {
                $headers[] = $key . ': ' . (is_scalar($value) ? (string)$value : '');
            }
        }
        $surfaces[] = [SignatureLibrary::SURFACE_HEADER, implode("\n", $headers)];
        $surfaces[] = [SignatureLibrary::SURFACE_COOKIE, (string)$request->getServer('HTTP_COOKIE')];
        return $surfaces;
    }

    /** Consecutive chunks overlap by this much so a signature cannot hide spanning a chunk boundary. */
    private const CHUNK_OVERLAP = 4096;

    /** Hard ceiling on chunk count: bounds worst-case work even with a very small $max against a huge body. */
    private const MAX_CHUNKS = 64;

    /**
     * Splits an oversized body into overlapping, $max-sized windows covering the whole body (up to
     * MAX_CHUNKS), instead of a single head+tail split with an unscanned gap in between - a gap that,
     * for any body larger than $max, a payload could simply be positioned inside of, bypassing every
     * signature while a legitimate (pre-fix: head-only or head+tail) prefix/suffix still looked clean.
     *
     * @return string[]
     */
    private function boundedBodyChunks(string $body, int $max): array
    {
        if ($max <= 0 || $body === '') {
            return [];
        }
        $len = strlen($body);
        if ($len <= $max) {
            return [$body];
        }
        $overlap = min(self::CHUNK_OVERLAP, intdiv($max, 4));
        $stride = max(1, $max - $overlap);
        $chunks = [];
        for ($offset = 0; $offset < $len; $offset += $stride) {
            $chunks[] = substr($body, $offset, $max);
            if ($offset + $max >= $len || count($chunks) >= self::MAX_CHUNKS) {
                break;
            }
        }
        $tail = substr($body, -$max);
        if (end($chunks) !== $tail) {
            $chunks[] = $tail;
        }
        return $chunks;
    }

    private function flatten(array $data, string $prefix = '', int $depth = 0): string
    {
        if ($depth > 8) {
            return '';
        }
        $lines = [];
        foreach ($data as $key => $value) {
            $name = $prefix === '' ? (string)$key : $prefix . '[' . $key . ']';
            if (is_array($value)) {
                $lines[] = $this->flatten($value, $name, $depth + 1);
            } elseif (is_scalar($value)) {
                $lines[] = $name . '=' . $value;
            }
        }
        return implode("\n", $lines);
    }

    private function toArray(mixed $value): array
    {
        if (is_array($value)) {
            return $value;
        }
        if (is_object($value) && method_exists($value, 'toArray')) {
            return (array)$value->toArray();
        }
        return [];
    }
}
