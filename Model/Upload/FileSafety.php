<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Upload;

/**
 * File name and content rules shared by the upload guards and the integrity scanner.
 */
class FileSafety
{
    /** Extensions a web server may execute or that change server behaviour. */
    public const EXECUTABLE_EXTENSIONS = [
        'php', 'php2', 'php3', 'php4', 'php5', 'php6', 'php7', 'php8', 'pht', 'phtm', 'phtml', 'phar', 'phps', 'pgif',
        'shtml', 'shtm', 'stm', 'htaccess', 'htpasswd', 'ini', 'cgi', 'pl', 'py', 'sh', 'asp', 'aspx', 'jsp', 'jspx',
    ];

    /** Subset that PHP-FPM/Apache would execute or that reconfigures the web server. */
    public const SERVER_EXECUTABLE_EXTENSIONS = [
        'php', 'php2', 'php3', 'php4', 'php5', 'php6', 'php7', 'php8', 'pht', 'phtm', 'phtml', 'phar', 'phps', 'pgif',
        'shtml', 'shtm', 'htaccess', 'htpasswd', 'cgi',
    ];

    /** File names that must never be written by an upload. */
    private const FORBIDDEN_NAMES = ['.htaccess', '.htpasswd', '.user.ini', 'php.ini', 'web.config'];

    private const MIME_EXTENSIONS = [
        'image/jpeg' => ['jpg', 'jpeg', 'jpe'],
        'image/pjpeg' => ['jpg', 'jpeg', 'jpe'],
        'image/png' => ['png'],
        'image/gif' => ['gif'],
        'image/webp' => ['webp'],
        'image/avif' => ['avif'],
        'image/bmp' => ['bmp'],
    ];

    /**
     * Strong, low false-positive markers of server-side code hidden in a file (polyglots, webshells).
     */
    private const CODE_PATTERN = '/<\?php\b|<\?=\s*[$\w(\'"`]|__halt_compiler\s*\(|\b(?:eval|assert|system|passthru|shell_exec'
        . '|base64_decode|gzinflate|str_rot13)\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)|base64_decode|gzinflate'
        . '|str_rot13|[\'"][A-Za-z0-9+\/=]{16,})|\{\{\s*(?:var|block|template|css|inlinecss|layout|config|trans)\b/i';

    /**
     * Validates a client-supplied file name. Returns a reason string, or null when acceptable.
     *
     * @param string[] $allowedExtensions empty = do not enforce an allowlist (deny-list checks still apply)
     */
    public function checkName(string $name, array $allowedExtensions = [], ?string $mimeType = null): ?string
    {
        if ($name === '' || str_contains($name, "\0") || preg_match('/[\/\\\\]|\.\./', $name)) {
            return 'invalid or path-like file name';
        }
        $lower = strtolower(trim($name));
        if (in_array($lower, self::FORBIDDEN_NAMES, true) || str_starts_with($lower, '.')) {
            return 'hidden or server configuration file name';
        }
        $segments = explode('.', $lower);
        array_shift($segments); // base name
        foreach ($segments as $segment) {
            if (in_array(rtrim($segment, " \t."), self::EXECUTABLE_EXTENSIONS, true)) {
                return 'executable extension ".' . $segment . '"';
            }
        }
        $extension = $segments ? (string)end($segments) : '';
        if ($extension === '') {
            return null; // Magento appends an extension derived from the verified MIME type.
        }
        if ($allowedExtensions && !in_array($extension, $allowedExtensions, true)) {
            return 'extension ".' . $extension . '" is not allowed';
        }
        if ($mimeType !== null && isset(self::MIME_EXTENSIONS[strtolower($mimeType)])
            && !in_array($extension, self::MIME_EXTENSIONS[strtolower($mimeType)], true)) {
            return 'extension ".' . $extension . '" does not match content type ' . $mimeType;
        }
        return null;
    }

    /**
     * True when ANY extension segment ("x.php.jpg", "x.jpg.phtml") is server-executable, or the name is a
     * server configuration file.
     */
    public function hasServerExecutableSegment(string $fileName): bool
    {
        $lower = strtolower(basename(trim($fileName)));
        if (in_array($lower, self::FORBIDDEN_NAMES, true)) {
            return true;
        }
        $segments = explode('.', $lower);
        array_shift($segments);
        foreach ($segments as $segment) {
            if (in_array(rtrim($segment, " \t."), self::SERVER_EXECUTABLE_EXTENSIONS, true)) {
                return true;
            }
        }
        return false;
    }

    public function isExecutableExtension(string $fileName): bool
    {
        $extension = strtolower(pathinfo($fileName, PATHINFO_EXTENSION));
        return in_array($extension, self::EXECUTABLE_EXTENSIONS, true);
    }

    /**
     * Returns a reason string when the content embeds server-side code, else null.
     */
    public function checkContent(string $content): ?string
    {
        if ($content === '') {
            return null;
        }
        if (preg_match(self::CODE_PATTERN, $content, $m) === 1) {
            return 'embedded code marker "' . substr(preg_replace('/[^\x20-\x7E]/', '?', $m[0]) ?? '', 0, 40) . '"';
        }
        return null;
    }
}
