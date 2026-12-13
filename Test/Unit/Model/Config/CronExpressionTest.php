<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model\Config;

use ReliantUs\MageSentinelShield\Model\Config\Backend\CronExpression;
use PHPUnit\Framework\TestCase;

class CronExpressionTest extends TestCase
{
    public function testValidExpressions(): void
    {
        $this->assertSame('17 * * * *', CronExpression::normalize('17 * * * *'));
        $this->assertSame('17 3 * * *', CronExpression::normalize("  17   3 * *\t* "));
        $this->assertSame('*/5 1-5 * * 1,3,5', CronExpression::normalize('*/5 1-5 * * 1,3,5'));
    }

    public function testInvalidExpressions(): void
    {
        foreach (['', '17 * * *', '17 * * * * *', 'hourly', '17 * * * *; rm -rf /', '1a * * * *'] as $bad) {
            $this->assertNull(CronExpression::normalize($bad), $bad);
        }
    }
}
