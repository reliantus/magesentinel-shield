<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model\Integrity\Check;

use Magento\Framework\App\Filesystem\DirectoryList;
use PHPUnit\Framework\TestCase;
use ReliantUs\MageSentinelShield\Model\Integrity\Check\EnabledModules;

class EnabledModulesTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/shield-enabled-modules-' . uniqid();
        mkdir($this->root . '/app/etc', 0777, true);
    }

    protected function tearDown(): void
    {
        $this->removeDir($this->root);
    }

    private function removeDir(string $dir): void
    {
        if (!is_dir($dir)) {
            return;
        }
        foreach (scandir($dir) ?: [] as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $path = $dir . '/' . $entry;
            is_dir($path) ? $this->removeDir($path) : unlink($path);
        }
        rmdir($dir);
    }

    private function writeConfig(array $modules): void
    {
        file_put_contents(
            $this->root . '/app/etc/config.php',
            "<?php\nreturn ['modules' => " . var_export($modules, true) . "];\n"
        );
    }

    private function buildCheck(): EnabledModules
    {
        $directoryList = $this->createMock(DirectoryList::class);
        $directoryList->method('getPath')->with(DirectoryList::CONFIG)->willReturn($this->root . '/app/etc');
        return new EnabledModules($directoryList);
    }

    public function testOnlyEnabledModulesAreTracked(): void
    {
        $this->writeConfig(['Magento_Catalog' => 1, 'Magento_Sample' => 0]);
        $items = $this->buildCheck()->run()['items'];
        $this->assertArrayHasKey('Magento_Catalog', $items);
        $this->assertArrayNotHasKey('Magento_Sample', $items);
    }

    /**
     * A brand-new module quietly enabling itself - its own controller/observer/crontab.xml job, reached
     * through normal Magento routing - is exactly the "hidden way to regain access" that survives a core
     * patch or a cleaned-up admin account, and it must drift-detect as a [NEW] item, not be ignored.
     */
    public function testReportsNewItemsIsTrueSoANewlyEnabledModuleIsFlagged(): void
    {
        $this->assertTrue($this->buildCheck()->reportsNewItems());
    }

    public function testMissingConfigFileDoesNotError(): void
    {
        $this->assertSame(['items' => [], 'suspicious' => []], $this->buildCheck()->run());
    }
}
