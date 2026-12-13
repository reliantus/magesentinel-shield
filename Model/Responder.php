<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

use Magento\Framework\App\Response\Http as HttpResponse;

/**
 * Builds block responses. Never reflects request data (no XSS / no oracle for payload tuning),
 * always non-cacheable, and carries a reference id that support staff can look up in the event log.
 *
 * Mutates and returns the request's shared response object rather than a Result\Raw. FrontControllerGuard
 * plugs Magento\Framework\App\FrontControllerInterface::dispatch(), and most implementors of that interface
 * return any ResultInterface (Raw included) just fine. Magento\GraphQl\Controller\GraphQl::dispatch(),
 * though, declares a native `: ResponseInterface` return type on the concrete method, which a plugin's
 * return value must satisfy at the interceptor boundary, before Magento's own tolerant top-level handling
 * (Magento\Framework\App\Http::launch()) ever sees it. A Raw result does not implement ResponseInterface,
 * so blocking a /graphql request threw an uncaught TypeError (HTTP 500) instead of the clean JSON error
 * below. Response\Http (which the shared response object is) satisfies ResponseInterface on every route,
 * GraphQL included, so building on it here instead removes that failure mode entirely.
 *
 * Type-hinted on the concrete class, not Response\HttpInterface: Magento's global di.xml only registers a
 * preference for the broader ResponseInterface -> Response\Http, not for HttpInterface itself, so asking
 * for the interface throws "Cannot instantiate interface" instead of resolving the shared instance. Magento
 * core hits the same constraint and type-hints the concrete class too (e.g. Customer\Model\Session,
 * App\PageCache\Kernel).
 */
class Responder
{
    public function __construct(private readonly HttpResponse $response)
    {
    }

    public function build(Decision $decision, string $area): HttpResponse
    {
        $result = $this->response;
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
            $result->setBody((string)json_encode([
                'errors' => [['message' => $message, 'extensions' => ['category' => 'security', 'reference' => $decision->reference]]],
            ]));
        } elseif (str_starts_with($area, 'webapi')) {
            $result->setHeader('Content-Type', 'application/json', true);
            $result->setBody((string)json_encode(['message' => $message, 'reference' => $decision->reference]));
        } else {
            $result->setHeader('Content-Type', 'text/html; charset=UTF-8', true);
            $result->setBody(
                '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="robots" content="noindex">'
                . '<title>' . $decision->statusCode . '</title></head><body><h1>' . htmlspecialchars($message) . '</h1>'
                . ($decision->statusCode === 404 ? '' : '<p>Reference: ' . htmlspecialchars($decision->reference) . '</p>')
                . '</body></html>'
            );
        }
        return $result;
    }
}
