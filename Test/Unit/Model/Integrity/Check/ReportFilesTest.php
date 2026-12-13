<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model\Integrity\Check;

use Magento\Framework\App\Filesystem\DirectoryList;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Model\Integrity\Check\ReportFiles;

class ReportFilesTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/shield-report-files-' . uniqid();
        mkdir($this->root . '/var/report', 0777, true);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->root . '/var/report/*') ?: [] as $file) {
            unlink($file);
        }
        rmdir($this->root . '/var/report');
        rmdir($this->root . '/var');
        rmdir($this->root);
    }

    private function run_(string $content): array
    {
        file_put_contents($this->root . '/var/report/abc123', $content);
        $directoryList = $this->createStub(DirectoryList::class);
        $directoryList->method('getRoot')->willReturn($this->root);
        $directoryList->method('getPath')->willReturn($this->root . '/var');
        return (new ReportFiles($directoryList))->run()['suspicious'];
    }

    #[DataProvider('plantedProvider')]
    public function testPlantedPhpIsFlagged(string $content): void
    {
        $this->assertCount(1, $this->run_($content));
    }

    public static function plantedProvider(): array
    {
        return [
            'long tag in serialized report' => ['a:1:{i:0;s:40:"<?php system($_GET[c]); ?>";}'],
            'short echo tag' => ['{"x":"<?= `id` ?>"}'],
            'uppercase tag' => ['<?PHP phpinfo();'],
            'guard present but payload follows' => ['<?php exit; ?>junk<?php system($_GET[c]);'],
        ];
    }

    #[DataProvider('cleanProvider')]
    public function testCleanReportsAreNotFlagged(string $content): void
    {
        $this->assertSame([], $this->run_($content));
    }

    public static function cleanProvider(): array
    {
        return [
            'stock serialized report' => ['a:2:{i:0;s:11:"Some error.";i:1;s:200:"#0 trace";}'],
            'patched exit guard only' => ['<?php exit; ?>a:1:{i:0;s:3:"err";}'],
            'patched rewrite of open tag' => ['<?php exit; ?>a:1:{i:0;s:12:"< ?php x";}'],
            'xml declaration is not php' => ['<?xml version="1.0"?><r/>'],
        ];
    }

    public function testMissingReportDirectoryDoesNotError(): void
    {
        $directoryList = $this->createStub(DirectoryList::class);
        $directoryList->method('getRoot')->willReturn($this->root);
        $directoryList->method('getPath')->willReturn($this->root . '/nowhere');
        $this->assertSame([], (new ReportFiles($directoryList))->run()['suspicious']);
    }
}
