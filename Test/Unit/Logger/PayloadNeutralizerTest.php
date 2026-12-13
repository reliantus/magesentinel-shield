<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Logger;

use ReliantUs\MageSentinelShield\Logger\Processor\PayloadNeutralizer;
use Monolog\Level;
use Monolog\LogRecord;
use PHPUnit\Framework\TestCase;

class PayloadNeutralizerTest extends TestCase
{
    public function testNeutralisesPhpTagsAndDirectives(): void
    {
        $record = new LogRecord(
            new \DateTimeImmutable(),
            'main',
            Level::Error,
            'Invalid style value <?php system($_GET[1]); ?> {{var x}}',
            ['input' => ['styles' => '<?= `id` ?>'], 'e' => new \RuntimeException('bad <?php x')]
        );
        $out = (new PayloadNeutralizer())($record);
        $this->assertStringNotContainsString('<?', $out->message);
        $this->assertStringNotContainsString('{{', $out->message);
        $this->assertStringNotContainsString('<?', $out->context['input']['styles']);
        $this->assertIsArray($out->context['e']);
        $this->assertStringNotContainsString('<?', $out->context['e']['message']);
    }

    public function testCleanRecordIsReturnedUnchanged(): void
    {
        $record = new LogRecord(new \DateTimeImmutable(), 'main', Level::Info, 'Order 100001 placed', ['id' => 5]);
        $this->assertSame($record, (new PayloadNeutralizer())($record));
    }
}
