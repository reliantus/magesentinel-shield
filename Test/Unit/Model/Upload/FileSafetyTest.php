<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Test\Unit\Model\Upload;

use ReliantUs\MageSentinelShield\Model\Upload\FileSafety;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class FileSafetyTest extends TestCase
{
    private FileSafety $safety;
    private array $allowed = ['jpg', 'jpeg', 'png', 'gif', 'webp'];

    protected function setUp(): void
    {
        $this->safety = new FileSafety();
    }

    #[DataProvider('maliciousNames')]
    public function testRejectsMaliciousNames(string $name, ?string $mime): void
    {
        $this->assertNotNull($this->safety->checkName($name, $this->allowed, $mime));
    }

    public static function maliciousNames(): array
    {
        return [
            'polyshell php' => ['shell.php', 'image/gif'],
            'double extension' => ['photo.php.jpg', 'image/jpeg'],
            'phtml' => ['a.phtml', 'image/png'],
            'phar' => ['x.phar', 'image/gif'],
            'trailing dot' => ['x.php.', 'image/gif'],
            'htaccess' => ['.htaccess', 'image/gif'],
            'user.ini' => ['.user.ini', 'image/gif'],
            'traversal' => ['../../pub/x.jpg', 'image/jpeg'],
            'null byte' => ["x.php\0.jpg", 'image/jpeg'],
            'not allowlisted' => ['x.svg', 'image/svg+xml'],
            'mime mismatch' => ['x.png', 'image/gif'],
            'uppercase' => ['SHELL.PHP5', 'image/gif'],
        ];
    }

    public function testAcceptsNormalImages(): void
    {
        $this->assertNull($this->safety->checkName('my.holiday.photo.JPG', $this->allowed, 'image/jpeg'));
        $this->assertNull($this->safety->checkName('logo.png', $this->allowed, 'image/png'));
        $this->assertNull($this->safety->checkName('no_extension', $this->allowed, 'image/gif'));
    }

    public function testDetectsPolyglotContent(): void
    {
        $this->assertNotNull($this->safety->checkContent("GIF89a\x01\x00\x01\x00<?php system(\$_GET['c']); ?>"));
        $this->assertNotNull($this->safety->checkContent("\xFF\xD8\xFF<?= `id` ?>"));
        $this->assertNotNull($this->safety->checkContent("\x89PNG....eval(base64_decode('ZWNobyAxOyBleGl0Ow=='))"));
        $this->assertNull($this->safety->checkContent("GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00!\xf9\x04;"));
    }

    public function testServerExecutableSegments(): void
    {
        $this->assertTrue($this->safety->hasServerExecutableSegment('x.php.jpg'));
        $this->assertTrue($this->safety->hasServerExecutableSegment('.htaccess'));
        $this->assertFalse($this->safety->hasServerExecutableSegment('installer.sh'));
        $this->assertFalse($this->safety->hasServerExecutableSegment('catalog.pdf'));
    }
}
