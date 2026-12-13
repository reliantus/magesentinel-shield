<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Integrity\Check;

use ReliantUs\MageSentinelShield\Model\Integrity\CheckInterface;
use Magento\Framework\App\Filesystem\DirectoryList;

abstract class AbstractFileCheck implements CheckInterface
{
    protected const MAX_FILES = 250000;

    public function __construct(protected readonly DirectoryList $directoryList)
    {
    }

    public function reportsNewItems(): bool
    {
        return true;
    }

    protected function root(): string
    {
        return rtrim($this->directoryList->getRoot(), '/');
    }

    protected function relative(string $absolute): string
    {
        return ltrim(substr($absolute, strlen($this->root())), '/');
    }

    /**
     * @param string[] $skipPrefixes relative-to-$dir prefixes to skip
     * @return \Generator<string> absolute file paths
     */
    protected function files(string $dir, array $skipPrefixes = []): \Generator
    {
        if (!is_dir($dir)) {
            return;
        }
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveCallbackFilterIterator(
                new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS),
                static function (\SplFileInfo $file) use ($dir, $skipPrefixes): bool {
                    if ($file->isLink()) {
                        return false;
                    }
                    $rel = ltrim(substr($file->getPathname(), strlen($dir)), '/');
                    foreach ($skipPrefixes as $prefix) {
                        if ($rel === rtrim($prefix, '/') || str_starts_with($rel, $prefix)) {
                            return false;
                        }
                    }
                    return true;
                }
            ),
            \RecursiveIteratorIterator::LEAVES_ONLY,
            \RecursiveIteratorIterator::CATCH_GET_CHILD
        );
        $count = 0;
        foreach ($iterator as $file) {
            if (++$count > static::MAX_FILES) {
                return;
            }
            if ($file->isFile()) {
                yield $file->getPathname();
            }
        }
    }

    /** Reads the head and tail of a file — enough to find appended/prepended polyglot payloads. */
    protected function sample(string $path, int $bytes = 65536): string
    {
        $handle = @fopen($path, 'rb');
        if ($handle === false) {
            return '';
        }
        $head = (string)fread($handle, $bytes);
        $size = (int)(fstat($handle)['size'] ?? 0);
        $tail = '';
        if ($size > $bytes * 2) {
            fseek($handle, -$bytes, SEEK_END);
            $tail = (string)fread($handle, $bytes);
        } elseif ($size > $bytes) {
            $tail = (string)fread($handle, $bytes);
        }
        fclose($handle);
        return $head . $tail;
    }
}
