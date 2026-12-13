<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model;

use ReliantUs\MageSentinelShield\Model\EndpointClassifier;
use Magento\Framework\App\Request\Http as HttpRequest;
use PHPUnit\Framework\TestCase;

class EndpointClassifierTest extends TestCase
{
    private function request(string $method, string $uri, array $post = []): HttpRequest
    {
        $request = $this->createStub(HttpRequest::class);
        $request->method('getMethod')->willReturn($method);
        $request->method('getRequestUri')->willReturn($uri);
        $request->method('getParam')->willReturn(null);
        $request->method('getPost')->willReturnCallback(fn ($key = null) => $key === null ? $post : ($post[$key] ?? null));
        return $request;
    }

    public function testGraphQlAliasBatchingIsFlagged(): void
    {
        $body = json_encode(['query' => 'mutation { a: generateCustomerToken(email: "v@x.io", password: "1") { token } '
            . 'b: generateCustomerToken(email: "v@x.io", password: "2") { token } }']);
        $result = (new EndpointClassifier())->classify($this->request('POST', '/graphql'), 'graphql', $body);
        $this->assertSame(2, $result['buckets']['login']);
        $this->assertSame(10, $result['signals']['GQL-001']);
        $this->assertSame('v@x.io', $result['account']);
    }

    public function testNamedOperationIsNotDoubleCounted(): void
    {
        $body = json_encode([
            'query' => 'mutation generateCustomerToken($email: String!, $password: String!) { generateCustomerToken(email: $email, password: $password) { token } }',
            'variables' => ['email' => 'Jane@Example.com', 'password' => 'x'],
        ]);
        $result = (new EndpointClassifier())->classify($this->request('POST', '/graphql'), 'graphql', $body);
        $this->assertSame(1, $result['buckets']['login']);
        $this->assertArrayNotHasKey('GQL-001', $result['signals']);
        $this->assertSame('jane@example.com', $result['account']);
    }

    public function testRestCardTestingTracksCart(): void
    {
        $result = (new EndpointClassifier())->classify(
            $this->request('POST', '/rest/default/V1/guest-carts/AbC123/payment-information'),
            'webapi_rest',
            '{"paymentMethod":{"method":"braintree"}}'
        );
        $this->assertSame(1, $result['buckets']['payment']);
        $this->assertSame('abc123', strtolower((string)$result['cart']));
    }

    public function testPolyShellDeliveryIsBucketed(): void
    {
        $result = (new EndpointClassifier())->classify(
            $this->request('POST', '/rest/V1/guest-carts/xyz/items'),
            'webapi_rest',
            '{"cartItem":{"product_option":{"extension_attributes":{"custom_options":[{"extension_attributes":{"file_info":{}}}]}}}}'
        );
        $this->assertSame(1, $result['buckets']['upload']);
    }

    public function testStorefrontLoginWithStoreCode(): void
    {
        $result = (new EndpointClassifier())->classify(
            $this->request('POST', '/default/customer/account/loginPost/', ['login' => ['username' => 'A@B.com']]),
            'frontend',
            ''
        );
        $this->assertSame(1, $result['buckets']['login']);
        $this->assertSame('a@b.com', $result['account']);
    }
}
