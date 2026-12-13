<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model;

use Magento\Framework\App\Response\Http as HttpResponse;
use Magento\Framework\App\ResponseInterface;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Model\Decision;
use ReliantUs\MageSentinelShield\Model\Responder;

class ResponderTest extends TestCase
{
    /**
     * Magento\GraphQl\Controller\GraphQl::dispatch() declares a native `: ResponseInterface` return
     * type on the concrete method. A plugin on FrontControllerInterface::dispatch() that returns
     * anything not satisfying that (a Result\Raw, for instance) is a fatal TypeError at the
     * interceptor boundary, surfaced to the client as an uncaught HTTP 500 instead of a clean,
     * attacker-visible 403/429. The block response therefore has to satisfy ResponseInterface on
     * every area, GraphQL included, not only the loosely-typed FrontControllerInterface contract.
     */
    public function testBuildReturnsAResponseInterfaceForGraphql(): void
    {
        // Response\Http satisfies ResponseInterface, so the GraphQl controller's strict native return
        // type is met on this path too, without needing a special case for the graphql area.
        $response = $this->createMock(HttpResponse::class);
        $response->method('setHttpResponseCode')->willReturnSelf();
        $response->method('setHeader')->willReturnSelf();
        $response->expects($this->once())->method('setBody')->with($this->callback(
            fn (string $body) => json_decode($body, true)['errors'][0]['message'] === 'Your request was blocked by the store security policy.'
        ));

        $result = (new Responder($response))->build(new Decision(403, 'TPL-001', 'abc123'), 'graphql');

        $this->assertInstanceOf(ResponseInterface::class, $result);
        $this->assertSame($response, $result);
    }

    public function testBuildSetsStatusAndReferenceHeaderForStorefront(): void
    {
        $response = $this->createMock(HttpResponse::class);
        $response->expects($this->once())->method('setHttpResponseCode')->with(429);
        $response->expects($this->atLeastOnce())->method('setHeader')
            ->with($this->anything(), $this->anything(), true)->willReturnSelf();
        $response->expects($this->once())->method('setBody')->with($this->callback(
            fn (string $body) => str_contains($body, 'Too many requests')
        ));

        (new Responder($response))->build(new Decision(429, 'RL-LOGIN', 'def456', 60), 'storefront');
    }

    public function testBuildUsesJsonBodyForWebapi(): void
    {
        $response = $this->createMock(HttpResponse::class);
        $response->method('setHttpResponseCode')->willReturnSelf();
        $response->method('setHeader')->willReturnSelf();
        $response->expects($this->once())->method('setBody')->with($this->callback(
            fn (string $body) => json_decode($body, true)['reference'] === 'ghi789'
        ));

        (new Responder($response))->build(new Decision(403, 'SQL-001', 'ghi789'), 'webapi_rest');
    }
}
