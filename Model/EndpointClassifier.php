<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model;

use Magento\Framework\App\Request\Http as HttpRequest;

/**
 * Maps a request to the abuse-prone business flows that automated (increasingly LLM-driven) bots target:
 * credential stuffing, fake registrations, password-reset abuse, card testing, coupon brute force,
 * account enumeration, contact/review spam and guest-cart file uploads (PolyShell delivery).
 *
 * Signature-less by design: these requests look perfectly valid to a WAF, so the only reliable
 * signal is velocity per IP, per account and per cart.
 */
class EndpointClassifier
{
    /** GraphQL operation name => bucket */
    private const GRAPHQL_OPERATIONS = [
        'generateCustomerToken' => 'login',
        'generateCustomerTokenAsAdmin' => 'login',
        'exchangeExternalCustomerToken' => 'login',
        'createCustomer' => 'register',
        'createCustomerV2' => 'register',
        'requestPasswordResetEmail' => 'password_reset',
        'resetPassword' => 'password_reset',
        'changeCustomerPassword' => 'password_reset',
        'placeOrder' => 'payment',
        'setPaymentMethodAndPlaceOrder' => 'payment',
        'setPaymentMethodOnCart' => 'payment',
        'createBraintreeClientToken' => 'payment',
        'createPaypalExpressToken' => 'payment',
        'applyCouponToCart' => 'coupon',
        'applyCouponsToCart' => 'coupon',
        'isEmailAvailable' => 'enumeration',
        'contactUs' => 'spam',
        'subscribeEmailToNewsletter' => 'spam',
        'createProductReview' => 'spam',
        'sendEmailToFriend' => 'spam',
        'guestOrder' => 'order_lookup',
        'guestOrderByToken' => 'order_lookup',
        'createGuestCart' => 'cart',
        'createEmptyCart' => 'cart',
    ];

    /** Buckets where repeating the operation inside ONE request (alias batching) is an attack. */
    private const NO_BATCH_BUCKETS = ['login', 'password_reset', 'coupon', 'payment', 'enumeration', 'register', 'order_lookup'];

    /** [method regex, path regex, bucket] — storefront controllers (lower-cased path). */
    private const FRONTEND_ROUTES = [
        ['POST', '#(?:^|/)customer/account/loginpost#', 'login'],
        ['POST', '#(?:^|/)customer/ajax/login#', 'login'],
        ['POST', '#(?:^|/)customer/account/createpost#', 'register'],
        ['POST', '#(?:^|/)customer/account/(?:forgotpasswordpost|resetpasswordpost)#', 'password_reset'],
        ['POST', '#(?:^|/)checkout/cart/couponpost#', 'coupon'],
        // Guest "Orders and Returns" lookup. Every sales/guest/* page accepts the oar_* POST fields,
        // so all of them are brute-force surfaces for order data (number + last name + ZIP/email).
        ['POST', '#(?:^|/)sales/guest/#', 'order_lookup'],
        // The emailed link: signed, so not guessable, but every attempt is still counted per IP.
        ['GET', '#(?:^|/)magesentinel/order/access#', 'order_lookup'],
        ['POST', '#(?:^|/)(?:contact/index/post|newsletter/subscriber/new|review/product/post|sendfriend/product/sendmail'
            . '|productalert/add)#', 'spam'],
        ['POST', '#(?:^|/)(?:multishipping/checkout/overviewpost|paypal/express/placeorder|braintree/paypal/placeorder)#', 'payment'],
    ];

    /** [method, path regex, bucket] — REST (lower-cased path, store code agnostic). */
    private const REST_ROUTES = [
        ['POST', '#/v1/integration/(?:customer|admin)/token/?$#', 'login'],
        // Every /v1/tfa/provider/* "anonymous" endpoint (google/authy/duo_security/u2fkey authenticate,
        // verify, send-token, configure, activate) takes a username+password and is a second path to an
        // admin access token or a password oracle - none of it is covered by the primary token route
        // above, so without this a stolen/guessed password lets an attacker brute-force the OTP/passcode
        // completely unthrottled.
        ['POST', '#/v1/tfa/provider/#', 'login'],
        ['POST', '#/v1/customers/?$#', 'register'],
        ['PUT', '#/v1/customers/password/?$#', 'password_reset'],
        ['POST', '#/v1/customers/resetpassword/?$#', 'password_reset'],
        ['POST', '#/v1/customers/isemailavailable/?$#', 'enumeration'],
        ['POST|PUT', '#/v1/(?:guest-carts/[^/]+|carts/mine)/(?:payment-information|order|selected-payment-method)/?$#', 'payment'],
        ['PUT|POST', '#/v1/(?:guest-carts/[^/]+|carts/mine)/coupons/#', 'coupon'],
        ['POST', '#/v1/guest-carts/?$#', 'cart'],
    ];

    /**
     * @return array{buckets: array<string,int>, signals: array<string,int>, account: ?string, cart: ?string, order: ?string}
     *         buckets: bucket => hits; signals: ruleId => score (abuse patterns)
     */
    public function classify(HttpRequest $request, string $area, string $body): array
    {
        $result = ['buckets' => [], 'signals' => [], 'account' => null, 'cart' => null, 'order' => null];
        $method = strtoupper((string)$request->getMethod());
        $path = strtolower((string)parse_url((string)$request->getRequestUri(), PHP_URL_PATH));

        if ($area === 'graphql') {
            return $this->classifyGraphQl($request, $body, $result);
        }

        $routes = $area === 'frontend' ? self::FRONTEND_ROUTES : (str_starts_with($area, 'webapi') ? self::REST_ROUTES : []);
        foreach ($routes as [$methods, $pattern, $bucket]) {
            if (preg_match('#^(?:' . $methods . ')$#', $method) && preg_match($pattern, $path)) {
                $result['buckets'][$bucket] = 1;
                break;
            }
        }

        if (str_starts_with($area, 'webapi')) {
            if ($method === 'POST' && preg_match('#/v1/guest-carts/[^/]+/items/?$#', $path)
                && stripos($body, 'file_info') !== false) {
                $result['buckets']['upload'] = 1;
            }
            if (isset($result['buckets']['payment']) && preg_match('#/v1/guest-carts/([^/]+)/#', $path, $m)) {
                $result['cart'] = $m[1];
            }
            if (isset($result['buckets']['login'])) {
                $decoded = json_decode($body, true);
                $result['account'] = is_array($decoded) && is_string($decoded['username'] ?? null)
                    ? $decoded['username'] : null;
            }
        } elseif ($area === 'frontend' && isset($result['buckets']['order_lookup'])) {
            $number = $request->getPost('oar_order_id');
            $result['order'] = is_string($number) ? $number : null;
        } elseif ($area === 'frontend' && isset($result['buckets']['login'])) {
            $login = $request->getPost('login');
            if (is_array($login) && is_string($login['username'] ?? null)) {
                $result['account'] = $login['username'];
            } else {
                $decoded = json_decode($body, true);
                $result['account'] = is_array($decoded) && is_string($decoded['username'] ?? null)
                    ? $decoded['username'] : null;
            }
        }

        if ($result['account'] !== null) {
            $result['account'] = $this->normalizeAccount($result['account']);
        }
        $result['order'] = $this->normalizeOrderNumber($result['order']);
        return $result;
    }

    /**
     * @param array{buckets: array<string,int>, signals: array<string,int>, account: ?string, cart: ?string, order: ?string} $result
     * @return array{buckets: array<string,int>, signals: array<string,int>, account: ?string, cart: ?string, order: ?string}
     */
    private function classifyGraphQl(HttpRequest $request, string $body, array $result): array
    {
        $operations = [];
        $decoded = $body !== '' ? json_decode($body, true) : null;
        if (is_array($decoded) && array_is_list($decoded)) {
            // Batched operations: one HTTP request, many GraphQL documents.
            if (count($decoded) > 10) {
                $result['signals']['GQL-002'] = 5;
            }
            $operations = $decoded;
        } elseif (is_array($decoded)) {
            $operations = [$decoded];
        } elseif ($request->getParam('query')) {
            $operations = [['query' => (string)$request->getParam('query'), 'variables' => $request->getParam('variables')]];
        } elseif ($body !== '') {
            $operations = [['query' => $body]]; // application/graphql
        }

        foreach ($operations as $operation) {
            if (!is_array($operation) || !is_string($operation['query'] ?? null)) {
                continue;
            }
            $query = $operation['query'];
            // Remove "mutation Name" / "query Name" / "fragment Name on" headers so they are not counted as fields.
            $fields = preg_replace('/\b(?:mutation|query|subscription|fragment)\s+[_A-Za-z]\w*/', ' ', $query) ?? $query;
            foreach (self::GRAPHQL_OPERATIONS as $name => $bucket) {
                $count = preg_match_all('/(?<![\w$])' . $name . '\s*(?=[({@])/', $fields);
                if (!$count) {
                    continue;
                }
                $result['buckets'][$bucket] = ($result['buckets'][$bucket] ?? 0) + $count;
                if ($count > 1 && in_array($bucket, self::NO_BATCH_BUCKETS, true)) {
                    $result['signals']['GQL-001'] = 10; // alias batching brute force
                }
                if ($bucket === 'login' && $result['account'] === null) {
                    $result['account'] = $this->extractEmail($query, $operation['variables'] ?? null);
                }
                if ($bucket === 'payment' && $result['cart'] === null) {
                    $result['cart'] = $this->extractCartId($query, $operation['variables'] ?? null);
                }
                if ($name === 'guestOrder' && $result['order'] === null) {
                    $result['order'] = $this->extractOrderNumber($query, $operation['variables'] ?? null);
                }
            }
            // __schema walks the whole schema; __type(name: "X") targets one type at a time instead,
            // which is just as effective for reconnaissance and is missed by a "__schema"-only check.
            // \b__type\b (not \b__type) so the ubiquitous, benign __typename meta-field never matches.
            if (str_contains($query, '__schema') || preg_match('/\b__type\b/', $query)) {
                $result['signals']['GQL-003'] = 2; // schema introspection = reconnaissance
            }
        }
        if ($result['account'] !== null) {
            $result['account'] = $this->normalizeAccount($result['account']);
        }
        $result['order'] = $this->normalizeOrderNumber($result['order']);
        return $result;
    }

    private function extractEmail(string $query, mixed $variables): ?string
    {
        $variables = $this->variablesArray($variables);
        $fromQuery = $this->resolveArgument($query, $variables, 'email', 254);
        if ($fromQuery !== null) {
            return $fromQuery;
        }
        foreach (['email', 'username'] as $key) {
            if (is_string($variables[$key] ?? null)) {
                return $variables[$key];
            }
        }
        // The variable may carry any name ($e, $user, ...): fall back to the first email-shaped value.
        return $this->findEmailShapedValue($variables, 0);
    }

    /**
     * Accounts are keyed case-, accent- and whitespace-insensitively: the database collation Magento runs on
     * resolves "jane@" and "jané@" (and "JANE@") to the same customer, so every spelling must share one counter.
     */
    private function normalizeAccount(string $account): string
    {
        $account = mb_strtolower(preg_replace('/^[\s\x{00A0}\x{200B}\x{FEFF}]+|[\s\x{00A0}\x{200B}\x{FEFF}]+$/u', '', $account) ?? $account, 'UTF-8');
        if (class_exists(\Normalizer::class)) {
            $decomposed = \Normalizer::normalize($account, \Normalizer::FORM_KD);
            if (is_string($decomposed)) {
                $account = preg_replace('/\p{Mn}+/u', '', $decomposed) ?? $account;
            }
        }
        return $account;
    }

    /** @return array<mixed> */
    private function variablesArray(mixed $variables): array
    {
        if (is_string($variables)) {
            $variables = json_decode($variables, true);
        }
        return is_array($variables) ? $variables : [];
    }

    private function findEmailShapedValue(array $data, int $depth): ?string
    {
        if ($depth > 3) {
            return null;
        }
        foreach ($data as $value) {
            if (is_string($value) && preg_match('/^[^@\s]{1,64}@[^@\s]{1,190}$/', $value) === 1) {
                return $value;
            }
            if (is_array($value) && ($found = $this->findEmailShapedValue($value, $depth + 1)) !== null) {
                return $found;
            }
        }
        return null;
    }

    /**
     * Value of a GraphQL argument, however it is spelled: "literal", """block string""", or $variable (looked
     * up in the variables, then in the variable's declared default). Matching only `arg: "literal"` let a
     * renamed variable, a block string or a JSON-string variables payload drop the key entirely.
     *
     * @param array<mixed> $variables
     */
    private function resolveArgument(string $query, array $variables, string $argument, int $max): ?string
    {
        $string = '"""(.*?)"""|"((?:[^"\\\\]|\\\\.)*)"';
        if (preg_match('/(?<![\w$])' . $argument . '\s*:\s*(?:' . $string . '|\$([_A-Za-z]\w*))/s', $query, $m, PREG_UNMATCHED_AS_NULL) !== 1) {
            return null;
        }
        $value = $m[1] ?? $this->unescapeLiteral($m[2]);
        if ($value === null && ($m[3] ?? null) !== null) {
            $name = $m[3];
            $value = is_string($variables[$name] ?? null) ? $variables[$name] : null;
            if ($value === null && preg_match('/\$' . $name . '\s*:\s*[^=)\s,]+\s*=\s*(?:' . $string . ')/s', $query, $d, PREG_UNMATCHED_AS_NULL) === 1) {
                $value = $d[1] ?? $this->unescapeLiteral($d[2]);
            }
        }
        return $value === null || $value === '' ? null : substr($value, 0, $max);
    }

    private function unescapeLiteral(?string $raw): ?string
    {
        if ($raw === null) {
            return null;
        }
        $decoded = json_decode('"' . $raw . '"');
        return is_string($decoded) ? $decoded : $raw;
    }

    /** Order numbers are compared case- and whitespace-insensitively so variants share one counter. */
    private function normalizeOrderNumber(?string $number): ?string
    {
        $number = strtolower(preg_replace('/[^a-z0-9-]/i', '', (string)$number) ?? '');
        return $number === '' ? null : substr($number, 0, 32);
    }

    private function extractOrderNumber(string $query, mixed $variables): ?string
    {
        $variables = $this->variablesArray($variables);
        $fromQuery = $this->resolveArgument($query, $variables, 'number', 64);
        if ($fromQuery !== null) {
            return $fromQuery;
        }
        if (is_string($variables['number'] ?? null)) {
            return $variables['number'];
        }
        return is_array($variables['input'] ?? null) && is_string($variables['input']['number'] ?? null)
            ? $variables['input']['number'] : null;
    }

    private function extractCartId(string $query, mixed $variables): ?string
    {
        $variables = $this->variablesArray($variables);
        $fromQuery = $this->resolveArgument($query, $variables, 'cart_id', 64);
        if ($fromQuery !== null) {
            return $fromQuery;
        }
        foreach (['cartId', 'cart_id'] as $key) {
            if (is_string($variables[$key] ?? null)) {
                return $variables[$key];
            }
        }
        return is_array($variables['input'] ?? null) && is_string($variables['input']['cart_id'] ?? null)
            ? $variables['input']['cart_id'] : null;
    }
}
