<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Inspector;

/**
 * High-confidence attack signatures, matched against NORMALISED input.
 *
 * Rules focus on payload classes that have no legitimate reason to appear in storefront,
 * customer REST or GraphQL traffic, and that drove the real Magento compromises:
 *  - template directive injection  (CosmicSting chain, TrojanOrders, StyleSmuggler CVE-2026-75650)
 *  - PHP code / log poisoning      (StyleSmuggler stage 1, PolyShell CVE-2026-48356 polyglots)
 *  - XXE                           (CosmicSting CVE-2024-34102)
 *  - path traversal / stream wrappers, PHP object injection, SQLi, skimmer-style XSS
 *  - out-of-band callback domains  (used by autonomous AI agents to confirm blind exploits)
 *  - reconnaissance probes and scanner fingerprints
 */
class SignatureLibrary
{
    public const SURFACE_PATH = 'path';
    public const SURFACE_QUERY = 'query';
    public const SURFACE_POST = 'post';
    public const SURFACE_BODY = 'body';
    public const SURFACE_HEADER = 'header';
    public const SURFACE_COOKIE = 'cookie';

    public const CATEGORY_TEMPLATE = 'template_injection';
    public const CATEGORY_PHP = 'php_injection';
    public const CATEGORY_XXE = 'xxe';
    public const CATEGORY_TRAVERSAL = 'path_traversal';
    public const CATEGORY_DESERIALIZE = 'object_injection';
    public const CATEGORY_SQLI = 'sql_injection';
    public const CATEGORY_XSS = 'xss';
    public const CATEGORY_CMD = 'command_injection';
    public const CATEGORY_OAST = 'oob_callback';
    public const CATEGORY_RECON = 'recon';

    private const ALL_BUT_COOKIE = [
        self::SURFACE_PATH, self::SURFACE_QUERY, self::SURFACE_POST, self::SURFACE_BODY, self::SURFACE_HEADER,
    ];
    private const EVERYWHERE = [
        self::SURFACE_PATH, self::SURFACE_QUERY, self::SURFACE_POST, self::SURFACE_BODY,
        self::SURFACE_HEADER, self::SURFACE_COOKIE,
    ];

    /**
     * @return array<int, array{id:string, category:string, score:int, pattern:string, surfaces:string[], description:string}>
     */
    public function getRules(): array
    {
        return [
            [
                'id' => 'TPL-001',
                'category' => self::CATEGORY_TEMPLATE,
                'score' => 10,
                'pattern' => '/\{\{\s*(?:var|block|template|layout|css|inlinecss|trans|depend|if|for|config|customvar'
                    . '|media|store|view|protocol|widget|htmlescape|escapehtml|skin|url|app)\b/i',
                'surfaces' => self::EVERYWHERE,
                'description' => 'Magento template directive in user input',
            ],
            [
                'id' => 'TPL-002',
                'category' => self::CATEGORY_TEMPLATE,
                'score' => 10,
                'pattern' => '/\b(?:getTemplateFilter|addAfterFilterCallback|setVariables|getFilter|setTemplateFilter)\s*\(/i',
                'surfaces' => [self::SURFACE_QUERY, self::SURFACE_POST, self::SURFACE_BODY, self::SURFACE_HEADER],
                'description' => 'Template filter method chaining (directive gadget)',
            ],
            [
                'id' => 'TPL-003',
                'category' => self::CATEGORY_TEMPLATE,
                'score' => 10,
                // StyleSmuggler stage 2 (CVE-2026-75650): styles[first] names a planted var/report file for
                // the template layer to include; generatorClass/second/with_resolved complete the gadget.
                'pattern' => '/\bstyles["\']?\s*(?:\[\s*["\']?|:\s*\{\s*["\']?)(?:first|second|generatorClass|with_resolved)\b/i',
                'surfaces' => [self::SURFACE_QUERY, self::SURFACE_POST, self::SURFACE_BODY],
                'description' => 'Template include gadget parameters (StyleSmuggler stage 2)',
            ],
            [
                'id' => 'PHP-001',
                'category' => self::CATEGORY_PHP,
                'score' => 10,
                // Function names only count when called with a payload-shaped argument, so shopper text such as
                // "audio system (black)" never matches.
                'pattern' => '/<\?(?:php\b|=)|__halt_compiler|\b(?:system|passthru|shell_exec|proc_open|popen|pcntl_exec'
                    . '|assert|eval|create_function|call_user_func(?:_array)?|base64_decode|gzinflate|gzuncompress'
                    . '|str_rot13|file_put_contents|move_uploaded_file)\s*\(\s*(?:[\'"`$]|base64_|gz|str_rot13|chr\s*\()/i',
                'surfaces' => self::EVERYWHERE,
                'description' => 'PHP code / webshell payload (log poisoning, polyglot)',
            ],
            [
                'id' => 'XXE-001',
                'category' => self::CATEGORY_XXE,
                'score' => 10,
                'pattern' => '/<!(?:DOCTYPE|ENTITY)[^>]*(?:SYSTEM|PUBLIC|%|\[)/i',
                'surfaces' => self::ALL_BUT_COOKIE,
                'description' => 'XML external entity declaration',
            ],
            [
                'id' => 'TRV-001',
                'category' => self::CATEGORY_TRAVERSAL,
                'score' => 10,
                'pattern' => '#(?:\.\.[/\\\\]){2,}|(?:^|[^a-z])(?:php|phar|zip|data|expect|glob|file|compress\.zlib'
                    . '|compress\.bzip2|ogg|rar|ssh2(?:\.\w+)?)://#i',
                'surfaces' => self::ALL_BUT_COOKIE,
                'description' => 'Directory traversal or PHP stream wrapper',
            ],
            [
                'id' => 'TRV-002',
                'category' => self::CATEGORY_TRAVERSAL,
                'score' => 10,
                'pattern' => '#(?:/etc/(?:passwd|shadow|hosts)|app/etc/(?:env|config)\.php|/proc/self/(?:environ|cmdline|fd)'
                    . '|var/log/\w+\.log|/\.git/(?:config|HEAD)|wp-config\.php)#i',
                'surfaces' => [self::SURFACE_QUERY, self::SURFACE_POST, self::SURFACE_BODY, self::SURFACE_HEADER],
                'description' => 'Reference to a sensitive file (LFI / log inclusion)',
            ],
            [
                'id' => 'DES-001',
                'category' => self::CATEGORY_DESERIALIZE,
                'score' => 10,
                'pattern' => '/(?:^|[^a-z0-9])[OC]:\+?\d+:"[^"]{1,200}":\d+:\{|a:\d+:\{[^}]*O:\d+:"/i',
                'surfaces' => self::EVERYWHERE,
                'description' => 'Serialized PHP object (POP gadget chain)',
            ],
            [
                'id' => 'SQL-001',
                'category' => self::CATEGORY_SQLI,
                'score' => 10,
                'pattern' => '/\bunion\b[\s(]+(?:all\s+|distinct\s+)?select\b|\binformation_schema\b|\b(?:sleep|benchmark'
                    . '|pg_sleep)\s*\(\s*\d|\bwaitfor\s+delay\b|\b(?:extractvalue|updatexml)\s*\(|\bload_file\s*\('
                    . '|\binto\s+(?:out|dump)file\b|[\'"]\s*(?:or|and)\s+[\'"]?\d+[\'"]?\s*=\s*[\'"]?\d+/i',
                'surfaces' => self::ALL_BUT_COOKIE,
                'description' => 'SQL injection',
            ],
            [
                'id' => 'XSS-001',
                'category' => self::CATEGORY_XSS,
                'score' => 10,
                'pattern' => '/<script\b|<iframe\b|<object\b|<embed\b|<svg\b[^>]*\bon[a-z]+\s*=|<img\b[^>]*\bon[a-z]+\s*='
                    . '|<[a-z]+\b[^>]*\bon(?:error|load|mouseover|focus|toggle|animationstart|pageshow|beforeunload)\s*='
                    . '|document\.(?:cookie|write)\s*[=(]/i',
                'surfaces' => [self::SURFACE_QUERY, self::SURFACE_POST, self::SURFACE_BODY, self::SURFACE_PATH],
                'description' => 'Script injection (stored XSS / skimmer loader)',
            ],
            [
                'id' => 'XSS-002',
                'category' => self::CATEGORY_XSS,
                'score' => 5,
                'pattern' => '/\b(?:java|vb)script\s*:\s*[a-z(]|String\.fromCharCode\s*\(|\batob\s*\(\s*[\'"]|\beval\s*\(/i',
                'surfaces' => [self::SURFACE_QUERY, self::SURFACE_POST, self::SURFACE_BODY, self::SURFACE_PATH],
                'description' => 'Obfuscated script fragment (scores, does not block alone)',
            ],
            [
                'id' => 'CMD-001',
                'category' => self::CATEGORY_CMD,
                'score' => 10,
                'pattern' => '/(?:[;|`]|\$\(|&&)\s*(?:(?:wget|curl)\s+(?:-|https?:)|(?:ba)?sh\s+-[ci]\b|nc(?:at)?\s+-[elnv]'
                    . '|cat\s+\/|uname\s+-a|whoami\b|chmod\s+[0-7+]|python3?\s+-c)/i',
                'surfaces' => [self::SURFACE_QUERY, self::SURFACE_POST, self::SURFACE_BODY, self::SURFACE_HEADER],
                'description' => 'OS command injection',
            ],
            [
                'id' => 'OOB-001',
                'category' => self::CATEGORY_OAST,
                'score' => 10,
                'pattern' => '/\b(?:[a-z0-9-]+\.)*(?:oast\.(?:fun|pro|live|site|online|me)|interact\.sh|interactsh\.com'
                    . '|burpcollaborator\.net|oastify\.com|dnslog\.cn|ceye\.io|requestbin\.(?:net|com)|pipedream\.net'
                    . '|webhook\.site|canarytokens\.com|ngrok(?:-free)?\.(?:io|app|dev))\b|\$\{jndi:/i',
                'surfaces' => self::ALL_BUT_COOKIE,
                'description' => 'Out-of-band callback domain (blind exploit confirmation)',
            ],
            [
                'id' => 'RCN-001',
                'category' => self::CATEGORY_RECON,
                'score' => 5,
                'pattern' => '#^/(?:pub/)?(?:\.env|\.git|\.svn|\.hg|\.ds_store|\.aws|\.ssh|\.idea|\.vscode|app/etc/|var/'
                    . '(?:log|backups|report|session)|phpinfo\.php|info\.php|test\.php|wp-login\.php|wp-admin|xmlrpc\.php'
                    . '|downloader|magmi|dev/tests|vendor/phpunit|server-status|composer\.(?:json|lock)|auth\.json'
                    . '|[^?]*\.(?:sql|bak|old|orig|swp|save|tar|tgz|gz|zip|7z)(?:$|\?))#i',
                'surfaces' => [self::SURFACE_PATH],
                'description' => 'Reconnaissance probe for secrets, backups or admin tools',
            ],
            [
                'id' => 'RCN-002',
                'category' => self::CATEGORY_RECON,
                'score' => 10,
                'pattern' => '/\b(?:sqlmap|nikto|nuclei|acunetix|nessus|openvas|wpscan|masscan|zgrab|dirbuster|gobuster'
                    . '|ffuf|feroxbuster|wfuzz|whatweb|jaeles|xray|arachni|w3af|commix|magescan)\b/i',
                'surfaces' => [self::SURFACE_HEADER],
                'description' => 'Known attack scanner signature',
            ],
            [
                'id' => 'RCN-003',
                'category' => self::CATEGORY_RECON,
                'score' => 10,
                'pattern' => '#/media/(?:custom_options|customer|customer_address|import|downloadable|tmp)/.*\.(?:ph(?:p\d?|t|tml|ar|s)|cgi|pl|sh)\b#i',
                'surfaces' => [self::SURFACE_PATH],
                'description' => 'Attempt to reach an uploaded webshell (PolyShell IOC)',
            ],
        ];
    }
}
