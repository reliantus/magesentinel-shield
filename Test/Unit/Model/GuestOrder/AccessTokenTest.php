<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model\GuestOrder;

use Magento\Framework\App\DeploymentConfig;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Model\GuestOrder\AccessToken;

class AccessTokenTest extends TestCase
{
    private const NOW = 1_800_000_000;

    private function tokens(string $key = "secret-key-one"): AccessToken
    {
        $config = $this->createStub(DeploymentConfig::class);
        $config->method('get')->willReturnCallback(fn ($path) => $path === 'crypt/key' ? $key : null);
        return new AccessToken($config);
    }

    public function testRoundTrip(): void
    {
        $token = $this->tokens()->create('000000123', 4, 1800, self::NOW);
        $this->assertSame(['increment_id' => '000000123', 'store_id' => 4], $this->tokens()->verify($token, self::NOW + 1799));
    }

    public function testExpires(): void
    {
        $token = $this->tokens()->create('000000123', 1, 1800, self::NOW);
        $this->assertNotNull($this->tokens()->verify($token, self::NOW + 1800));
        $this->assertNull($this->tokens()->verify($token, self::NOW + 1801));
    }

    public function testTokenSignedWithAnotherKeyIsRejected(): void
    {
        $forged = $this->tokens('attacker-key')->create('000000123', 1, 1800, self::NOW);
        $this->assertNull($this->tokens()->verify($forged, self::NOW));
    }

    public function testTamperedPayloadIsRejected(): void
    {
        $token = $this->tokens()->create('000000123', 1, 1800, self::NOW);
        [$payload, $signature] = explode('.', $token);
        $evil = rtrim(strtr(base64_encode('v1|000000124|1|' . (self::NOW + 99999)), '+/', '-_'), '=');
        $this->assertNull($this->tokens()->verify($evil . '.' . $signature, self::NOW), 'other order, same signature');
        $this->assertNull($this->tokens()->verify($payload . '.' . strrev($signature), self::NOW), 'bad signature');
    }

    /** @dataProvider-less loop: malformed input must never throw. */
    public function testMalformedTokensAreRejectedWithoutErrors(): void
    {
        foreach (['', '.', 'a.b.c', 'abc', str_repeat('A', 600), '....', "x\0y.z", '!!!.@@@', 'e30.e30'] as $bad) {
            $this->assertNull($this->tokens()->verify($bad, self::NOW), json_encode($bad));
        }
    }

    public function testOrderNumbersContainingTheSeparatorAreRefused(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->tokens()->create('1|2', 1, 1800, self::NOW);
    }

    public function testMinimumLifetimeAndMissingKey(): void
    {
        $token = $this->tokens()->create('1', 1, 5, self::NOW);
        $this->assertNotNull($this->tokens()->verify($token, self::NOW + 59), 'lifetime is at least 60 seconds');

        $this->expectException(\RuntimeException::class);
        $this->tokens('')->create('1', 1, 60, self::NOW);
    }

    public function testNewestOfSeveralEncryptionKeysSigns(): void
    {
        $token = $this->tokens("old-key\nnew-key")->create('9', 1, 600, self::NOW);
        $this->assertNotNull($this->tokens('new-key')->verify($token, self::NOW));
        $this->assertNull($this->tokens('old-key')->verify($token, self::NOW));
    }
}
