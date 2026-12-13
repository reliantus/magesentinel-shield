<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model;

use ReliantUs\MageSentinelShield\Model\EndpointClassifier;
use Magento\Framework\App\Request\Http as HttpRequest;
use PHPUnit\Framework\Attributes\DataProvider;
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

    /**
     * Live-confirmed gap: only `email: "literal"` and variables literally named email/username produced an
     * account key. Any other spelling of the same login dropped the key, so the per-account throttle (the
     * defence against IP-rotating credential stuffing) never ran while Magento still resolved the same account.
     */
    #[DataProvider('equivalentLoginProvider')]
    public function testEveryEquivalentLoginSpellingSharesOneAccountKey(string $query, mixed $variables): void
    {
        $payload = ['query' => $query] + ($variables === null ? [] : ['variables' => $variables]);
        $result = (new EndpointClassifier())->classify($this->request('POST', '/graphql'), 'graphql', json_encode($payload));
        $this->assertSame(1, $result['buckets']['login']);
        $this->assertSame('jane@example.com', $result['account']);
    }

    public static function equivalentLoginProvider(): array
    {
        $call = 'generateCustomerToken(email: %s, password: "x") { token }';
        return [
            'inline literal' => ['mutation { ' . sprintf($call, '"jane@example.com"') . ' }', null],
            'block string' => ['mutation { ' . sprintf($call, '"""jane@example.com"""') . ' }', null],
            'unicode escape' => ['mutation { ' . sprintf($call, '"j\\u0061ne@example.com"') . ' }', null],
            'upper case' => ['mutation { ' . sprintf($call, '"JANE@Example.COM"') . ' }', null],
            'variable named email' => ['mutation($email: String!) { ' . sprintf($call, '$email') . ' }', ['email' => 'jane@example.com']],
            'variable renamed $e' => ['mutation($e: String!) { ' . sprintf($call, '$e') . ' }', ['e' => 'jane@example.com']],
            'variable renamed $user' => ['mutation($user: String!) { ' . sprintf($call, '$user') . ' }', ['user' => 'jane@example.com']],
            'variables sent as a JSON string' => ['mutation($e: String!) { ' . sprintf($call, '$e') . ' }', '{"e":"jane@example.com"}'],
            'declared default value' => ['mutation($e: String = "jane@example.com") { ' . sprintf($call, '$e') . ' }', null],
            'declared block-string default' => ['mutation($e: String = """jane@example.com""") { ' . sprintf($call, '$e') . ' }', null],
            'unrelated variable listed first' => ['mutation($p: String!, $e: String!) { generateCustomerToken(email: $e, password: $p) { token } }', ['p' => 'secret', 'e' => 'jane@example.com']],
            'whitespace and newline around colon' => ["mutation { generateCustomerToken(email\n :\n \"jane@example.com\", password: \"x\") { token } }", null],
            'accented spelling' => ['mutation { ' . sprintf($call, '"jan\u00e9@example.com"') . ' }', null],
            'decomposed accent spelling' => ['mutation { ' . sprintf($call, "\"jane\u{0301}@example.com\"") . ' }', null],
            'padded with non-breaking space' => ['mutation { ' . sprintf($call, "\"\u{00A0}jane@example.com\u{00A0}\"") . ' }', null],
        ];
    }

    public function testAnOverlongEmailIsTruncatedNotDropped(): void
    {
        $body = json_encode(['query' => 'mutation { generateCustomerToken(email: "' . str_repeat('a', 400) . '@x.io", password: "x") { token } }']);
        $result = (new EndpointClassifier())->classify($this->request('POST', '/graphql'), 'graphql', $body);
        $this->assertNotNull($result['account']);
    }

    public function testCartAndOrderKeysSurviveRenamedVariablesToo(): void
    {
        $cart = json_encode([
            'query' => 'mutation($c: String!) { setPaymentMethodOnCart(input: {cart_id: $c, payment_method: {code: "x"}}) { cart { id } } }',
            'variables' => ['c' => 'AbCdEf0123456789'],
        ]);
        $result = (new EndpointClassifier())->classify($this->request('POST', '/graphql'), 'graphql', $cart);
        $this->assertSame('AbCdEf0123456789', $result['cart']);

        $order = json_encode([
            'query' => 'query($n: String!) { guestOrder(input: {number: $n, email: "a@b.io", postcode: "1"}) { number } }',
            'variables' => ['n' => '000000123'],
        ]);
        $result = (new EndpointClassifier())->classify($this->request('POST', '/graphql'), 'graphql', $order);
        $this->assertSame('000000123', $result['order']);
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

    public function testStorefrontGuestOrderLookupTracksOrderNumber(): void
    {
        $result = (new EndpointClassifier())->classify(
            $this->request('POST', '/default/sales/guest/view/', [
                'oar_order_id' => ' 000000123 ', 'oar_billing_lastname' => 'Smith', 'oar_type' => 'zip', 'oar_zip' => '2000',
            ]),
            'frontend',
            ''
        );
        $this->assertSame(1, $result['buckets']['order_lookup']);
        $this->assertSame('000000123', $result['order']);
    }

    public function testEveryGuestOrderPageAcceptingPostIsCovered(): void
    {
        foreach (['printInvoice', 'printShipment', 'printCreditmemo', 'invoice', 'shipment', 'creditmemo', 'reorder', 'print'] as $page) {
            $result = (new EndpointClassifier())->classify(
                $this->request('POST', '/sales/guest/' . $page . '/', ['oar_order_id' => '5']),
                'frontend',
                ''
            );
            $this->assertSame(1, $result['buckets']['order_lookup'] ?? 0, $page);
        }
    }

    public function testGuestOrderFormPageViewIsNotCounted(): void
    {
        $result = (new EndpointClassifier())->classify($this->request('GET', '/sales/guest/form/'), 'frontend', '');
        $this->assertArrayNotHasKey('order_lookup', $result['buckets']);
    }

    public function testGraphQlGuestOrderWithVariables(): void
    {
        $body = json_encode([
            'query' => 'query guestOrder($input: GuestOrderInformationInput!) { guestOrder(input: $input) { number } }',
            'variables' => ['input' => ['number' => '000000456', 'email' => 'a@b.c', 'lastname' => 'Doe']],
        ]);
        $result = (new EndpointClassifier())->classify($this->request('POST', '/graphql'), 'graphql', $body);
        $this->assertSame(1, $result['buckets']['order_lookup']);
        $this->assertSame('000000456', $result['order']);
        $this->assertArrayNotHasKey('GQL-001', $result['signals']);
    }

    public function testGraphQlGuestOrderAliasBatchingIsFlagged(): void
    {
        $lookups = '';
        foreach (range(1, 50) as $i) {
            $lookups .= sprintf('a%d: guestOrder(input: {number: "%09d", email: "a@b.c", lastname: "Doe"}) { number } ', $i, $i);
        }
        $result = (new EndpointClassifier())->classify($this->request('POST', '/graphql'), 'graphql', json_encode(['query' => '{ ' . $lookups . '}']));
        $this->assertSame(50, $result['buckets']['order_lookup']);
        $this->assertSame(10, $result['signals']['GQL-001'], 'batched lookups are blocked outright');
    }

    public function testGraphQlGuestOrderByTokenIsBucketedWithoutOrderNumber(): void
    {
        $body = json_encode(['query' => '{ guestOrderByToken(input: {token: "abc"}) { number } }']);
        $result = (new EndpointClassifier())->classify($this->request('POST', '/graphql'), 'graphql', $body);
        $this->assertSame(1, $result['buckets']['order_lookup']);
        $this->assertNull($result['order']);
    }

    public function testEmailedAccessLinkCountsTowardsTheLookupLimit(): void
    {
        $result = (new EndpointClassifier())->classify($this->request('GET', '/default/magesentinel/order/access/?t=abc'), 'frontend', '');
        $this->assertSame(1, $result['buckets']['order_lookup']);
    }

    public function testSchemaIntrospectionIsFlagged(): void
    {
        $body = json_encode(['query' => '{ __schema { types { name } } }']);
        $result = (new EndpointClassifier())->classify($this->request('POST', '/graphql'), 'graphql', $body);
        $this->assertSame(2, $result['signals']['GQL-003']);
    }

    /**
     * __type(name: "X") introspects one type at a time instead of walking the whole schema with
     * __schema, but it is just as effective for reconnaissance and was previously undetected.
     */
    public function testPerTypeIntrospectionIsFlagged(): void
    {
        $body = json_encode(['query' => '{ __type(name: "Customer") { name fields { name } } }']);
        $result = (new EndpointClassifier())->classify($this->request('POST', '/graphql'), 'graphql', $body);
        $this->assertSame(2, $result['signals']['GQL-003']);
    }

    public function testTypenameMetaFieldIsNotFlaggedAsIntrospection(): void
    {
        $body = json_encode(['query' => '{ products(search: "bag") { items { __typename sku } } }']);
        $result = (new EndpointClassifier())->classify($this->request('POST', '/graphql'), 'graphql', $body);
        $this->assertArrayNotHasKey('GQL-003', $result['signals']);
    }

    /**
     * /v1/tfa/provider/*\/authenticate is a second, "anonymous"-resource path to an admin access
     * token (username+password+OTP) that is distinct from /v1/integration/admin/token, and a stolen
     * or guessed password otherwise lets an attacker brute-force the OTP against it unthrottled.
     */
    public function testTwoFactorAuthProviderEndpointsShareTheLoginBucket(): void
    {
        foreach ([
            '/rest/V1/tfa/provider/google/authenticate',
            '/rest/V1/tfa/provider/authy/authenticate',
            '/rest/V1/tfa/provider/authy/send-token/sms',
            '/rest/V1/tfa/provider/duo_security/authenticate',
            '/rest/V1/tfa/provider/u2fkey/verify',
        ] as $uri) {
            $result = (new EndpointClassifier())->classify(
                $this->request('POST', $uri),
                'webapi_rest',
                '{"username":"admin","password":"x","otp":"123456"}'
            );
            $this->assertSame(1, $result['buckets']['login'] ?? null, "$uri must be bucketed as login");
            $this->assertSame('admin', $result['account']);
        }
    }
}
