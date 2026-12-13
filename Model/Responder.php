<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

use Magento\Framework\Controller\Result\Raw;
use Magento\Framework\Controller\Result\RawFactory;

/**
 * Builds block responses. Never reflects request data (no XSS / no oracle for payload tuning),
 * always non-cacheable, and carries a reference id that support staff can look up in the event log.
 */
class Responder
{
    public function __construct(private readonly RawFactory $rawFactory)
    {
    }

    public function build(Decision $decision, string $area): Raw
    {
        $result = $this->rawFactory->create();
        $result->setHttpResponseCode($decision->statusCode);
        $result->setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0', true);
        $result->setHeader('X-Content-Type-Options', 'nosniff', true);
        $result->setHeader('X-Block-Ref', $decision->reference, true);
        if ($decision->retryAfter > 0) {
            $result->setHeader('Retry-After', (string)$decision->retryAfter, true);
        }

        $message = match ($decision->statusCode) {
            404 => 'Not Found',
            429 => 'Too many requests. Please wait and try again.',
            default => 'Your request was blocked by the store security policy.',
        };

        if ($area === 'graphql') {
            $result->setHeader('Content-Type', 'application/json', true);
            $result->setContents((string)json_encode([
                'errors' => [['message' => $message, 'extensions' => ['category' => 'security', 'reference' => $decision->reference]]],
            ]));
        } elseif (str_starts_with($area, 'webapi')) {
            $result->setHeader('Content-Type', 'application/json', true);
            $result->setContents((string)json_encode(['message' => $message, 'reference' => $decision->reference]));
        } else {
            $result->setHeader('Content-Type', 'text/html; charset=UTF-8', true);
            $result->setContents(
                '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="robots" content="noindex">'
                . '<title>' . $decision->statusCode . '</title></head><body><h1>' . htmlspecialchars($message) . '</h1>'
                . ($decision->statusCode === 404 ? '' : '<p>Reference: ' . htmlspecialchars($decision->reference) . '</p>')
                . '</body></html>'
            );
        }
        return $result;
    }
}
