<?php
declare(strict_types=1);

namespace ReliantUs\MageSentinelShield\Model\Audit;

use ReliantUs\MageSentinelShield\Model\Config;
use Magento\Framework\Api\ImageContentValidator;
use Magento\Framework\Api\Data\ImageContentInterfaceFactory;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\App\State;
use Magento\Framework\Module\Manager as ModuleManager;

/**
 * Configuration posture review. Each finding: severity, code, title, current value, recommendation.
 */
class PostureAuditor
{
    public const CRITICAL = 'CRITICAL';
    public const HIGH = 'HIGH';
    public const MEDIUM = 'MEDIUM';
    public const LOW = 'LOW';
    public const PASS = 'PASS';

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly DeploymentConfig $deploymentConfig,
        private readonly ModuleManager $moduleManager,
        private readonly State $appState,
        private readonly DirectoryList $directoryList,
        private readonly ImageContentInterfaceFactory $imageContentFactory,
        private readonly Config $config
    ) {
    }

    /**
     * @return array<int, array{severity:string, code:string, title:string, current:string, recommendation:string}>
     */
    public function audit(): array
    {
        $f = [];
        $root = rtrim($this->directoryList->getRoot(), '/');

        // --- Known exploited vulnerabilities -------------------------------------------------------------
        $coreVulnerable = $this->isCoreVulnerableToPolyShell();
        $guarded = $this->config->isEnabled() && $this->config->isUploadGuardEnabled();
        $f[] = $this->finding(
            $coreVulnerable ? ($guarded ? self::MEDIUM : self::CRITICAL) : self::PASS,
            'CVE-2026-48356',
            'PolyShell: core image validator accepts executable file names',
            $coreVulnerable ? ('core vulnerable; MageSentinel Shield upload guard ' . ($guarded ? 'ACTIVE (mitigated)' : 'DISABLED')) : 'core rejects .php',
            'Apply Adobe APSB26-73 / upgrade; keep magesentinel_shield/upload/enabled=1; check pub/media/custom_options for shells.'
        );
        $hotfix = $this->findHotfixEvidence($root, 'VULN-39341');
        $f[] = $this->finding(
            $hotfix ? self::PASS : self::CRITICAL,
            'CVE-2026-75650',
            'StyleSmuggler unauthenticated RCE hotfix (APSB26-146 / VULN-39341)',
            $hotfix ?: 'no evidence of VULN-39341 in composer.json / patches / m2-hotfixes',
            'Apply VULN-39341 (or the release that includes it), then ROTATE the encryption key and all secrets, '
            . 'and hunt for compromise since 2026-09-04. MageSentinel Shield log neutraliser + template-directive rules are a stop-gap only.'
        );

        // --- Admin & authentication ----------------------------------------------------------------------
        $tfa = $this->moduleManager->isEnabled('Magento_TwoFactorAuth');
        $f[] = $this->finding($tfa ? self::PASS : self::CRITICAL, 'ADM-2FA', 'Admin two-factor authentication',
            $tfa ? 'Magento_TwoFactorAuth enabled' : 'Magento_TwoFactorAuth DISABLED',
            'bin/magento module:enable Magento_TwoFactorAuth && setup:upgrade; use Google Authenticator/Duo/U2F (WebAuthn).');

        $frontName = (string)$this->deploymentConfig->get('backend/frontName');
        $weakNames = ['admin', 'backend', 'adminhtml', 'administrator', 'manage', 'panel', 'admin_1'];
        $f[] = $this->finding(in_array(strtolower($frontName), $weakNames, true) ? self::HIGH : self::PASS,
            'ADM-PATH', 'Admin URL is guessable', 'backend/frontName = ' . $frontName,
            'bin/magento setup:config:set --backend-frontname=<random-non-dictionary-string>; also restrict by IP (magesentinel_shield/admin/ip_allowlist or web server).');

        $f[] = $this->finding($this->config->getAdminIpAllowlist() ? self::PASS : self::MEDIUM, 'ADM-IP',
            'Admin IP allowlist', $this->config->getAdminIpAllowlist() ? 'configured' : 'not configured',
            'Restrict admin to VPN/office egress (magesentinel_shield/admin/ip_allowlist or at the edge).');

        $this->expectMax($f, 'admin/security/session_lifetime', 900, self::MEDIUM, 'ADM-SESS', 'Admin session lifetime (seconds)');
        $this->expectValue($f, 'admin/security/use_form_key', '1', self::HIGH, 'ADM-FORMKEY', 'Admin secret keys in URLs');
        $this->expectValue($f, 'admin/security/admin_account_sharing', '0', self::MEDIUM, 'ADM-SHARE', 'Admin account sharing');
        $this->expectMax($f, 'admin/security/lockout_failures', 6, self::MEDIUM, 'ADM-LOCK', 'Admin lockout after failures', 1);
        $this->expectValue($f, 'admin/security/password_is_forced', '1', self::LOW, 'ADM-PWCHG', 'Force admin password change');

        $this->expectMax($f, 'customer/password/lockout_failures', 10, self::MEDIUM, 'CUS-LOCK', 'Customer lockout after failures', 1);
        $this->expectMin($f, 'customer/password/minimum_password_length', 12, self::LOW, 'CUS-PWLEN', 'Customer minimum password length');
        $this->expectMin($f, 'customer/password/required_character_classes_number', 3, self::LOW, 'CUS-PWCLS', 'Customer password character classes');

        $lac = $this->moduleManager->isEnabled('Magento_LoginAsCustomer')
            && $this->scopeConfig->isSetFlag('login_as_customer/general/enabled');
        $f[] = $this->finding($lac ? self::MEDIUM : self::PASS, 'ADM-LAC', 'Login as Customer',
            $lac ? 'enabled' : 'disabled',
            'If not required, disable; otherwise keep customer opt-in (allow remote shopping assistance) and restrict the ACL to few roles.');

        // --- Bot / abuse controls -----------------------------------------------------------------------
        $captchaTargets = [
            'recaptcha_frontend/type_for/customer_login' => 'customer login',
            'recaptcha_frontend/type_for/customer_create' => 'registration',
            'recaptcha_frontend/type_for/customer_forgot_password' => 'forgot password',
            'recaptcha_frontend/type_for/place_order' => 'place order (card testing)',
            'recaptcha_frontend/type_for/coupon_code' => 'coupon code',
            'recaptcha_frontend/type_for/contact' => 'contact form',
            'recaptcha_frontend/type_for/newsletter' => 'newsletter',
            'recaptcha_frontend/type_for/guest_order_lookup' => 'guest order lookup',
            'recaptcha_backend/type_for/user_login' => 'admin login',
            'recaptcha_backend/type_for/user_forgot_password' => 'admin forgot password',
        ];
        $missing = [];
        foreach ($captchaTargets as $path => $label) {
            if ((string)$this->scopeConfig->getValue($path) === '') {
                $missing[] = $label;
            }
        }
        $f[] = $this->finding(
            !$missing ? self::PASS : (in_array('place order (card testing)', $missing, true) ? self::HIGH : self::MEDIUM),
            'BOT-CAPTCHA', 'reCAPTCHA coverage on abuse-prone forms',
            $missing ? 'missing: ' . implode(', ', $missing) : 'all covered',
            'Configure reCAPTCHA v3/invisible (Stores > Config > Security > Google reCAPTCHA) for storefront, REST and GraphQL; '
            . 'consider an edge bot-management product, since solver services and AI agents bypass CAPTCHA alone.'
        );
        $guestMode = (string)$this->scopeConfig->getValue('magesentinel_shield/guest_orders/access_mode');
        $f[] = $this->finding(
            $guestMode === Config::GUEST_ORDER_EMAIL_LINK ? self::PASS : self::MEDIUM,
            'BOT-GUESTORDER', 'Guest order lookup (Orders and Returns)',
            $guestMode === Config::GUEST_ORDER_EMAIL_LINK ? 'emailed secure link' : 'shows the order to anyone who guesses number + last name + ZIP/email',
            'Set Stores > Configuration > ReliantUs > MageSentinel Shield > Guest Order Lookup to "Email a secure link", '
            . 'so brute-forcing the form reveals no order data.'
        );
        $this->expectValue($f, 'sales/backpressure/enabled', '1', self::HIGH, 'BOT-BACKPRESSURE',
            'Native order-placement rate limiting (sales/backpressure)');

        // --- API surface --------------------------------------------------------------------------------
        $this->expectValue($f, 'webapi/webapisecurity/allow_insecure', '0', self::HIGH, 'API-ANON', 'Anonymous access to catalog/store/CMS REST');
        $this->expectValue($f, 'oauth/consumer/enable_integration_as_bearer', '0', self::MEDIUM, 'API-BEARER', 'Integration tokens usable as bearer');
        $introspection = (bool)$this->deploymentConfig->get('graphql/disable_introspection');
        $f[] = $this->finding($introspection ? self::PASS : self::LOW, 'API-GQL-INTRO', 'GraphQL introspection',
            $introspection ? 'disabled' : 'enabled',
            "Set 'graphql' => ['disable_introspection' => true] in env.php for production to slow down automated mapping.");
        $swagger = $this->moduleManager->isEnabled('Magento_Swagger');
        $f[] = $this->finding($swagger && $this->getMode() === State::MODE_PRODUCTION ? self::LOW : self::PASS, 'API-SWAGGER',
            'Swagger UI', $swagger ? 'module enabled' : 'disabled',
            'Disable Magento_Swagger, Magento_SwaggerWebapi, Magento_SwaggerWebapiAsync in production.');

        // --- Deployment / platform ----------------------------------------------------------------------
        $mode = $this->getMode();
        $f[] = $this->finding($mode === State::MODE_PRODUCTION ? self::PASS : self::HIGH, 'DEP-MODE', 'Application mode', $mode,
            'bin/magento deploy:mode:set production (no on-the-fly code generation, no verbose errors).');
        $f[] = $this->finding($this->deploymentConfig->get('directories/document_root_is_pub') ? self::PASS : self::HIGH,
            'DEP-DOCROOT', 'Web server document root is pub/',
            $this->deploymentConfig->get('directories/document_root_is_pub') ? 'yes' : 'no',
            'Point the virtual host to <root>/pub so app/, var/, vendor/ and setup/ are never web-reachable.');

        $env = $root . '/app/etc/env.php';
        if (is_file($env)) {
            $perms = fileperms($env) & 0777;
            $bad = ($perms & 0o022) !== 0 || ($perms & 0o004) !== 0;
            $f[] = $this->finding($bad ? self::HIGH : self::PASS, 'DEP-ENVPERM', 'app/etc/env.php permissions',
                sprintf('%04o', $perms), 'chmod 640 (or 440 in production); owner = deploy user, group = php-fpm group.');
        }
        $keys = array_filter(preg_split('/\s+/', (string)$this->deploymentConfig->get('crypt/key')) ?: []);
        $f[] = $this->finding(self::MEDIUM, 'DEP-CRYPT', 'Encryption key rotation',
            count($keys) . ' key(s) in keyring',
            'Rotate after any suspected compromise and after applying VULN-39341: bin/magento encryption:key:change, '
            . 'then re-encrypt payment/integration secrets. Keep env.php out of backups/repos.');

        $session = (string)$this->deploymentConfig->get('session/save');
        $f[] = $this->finding($session === 'redis' ? self::PASS : self::LOW, 'DEP-SESSION', 'Session storage', $session ?: 'files',
            'Use Redis/Valkey for sessions (and cache, so MageSentinel Shield counters/bans are shared across web nodes).');
        $cacheBackend = (string)$this->deploymentConfig->get('cache/frontend/default/backend');
        $f[] = $this->finding(str_contains(strtolower($cacheBackend), 'redis') ? self::PASS : self::MEDIUM, 'DEP-CACHE',
            'Shared cache backend', $cacheBackend ?: 'file',
            'Use Redis/Valkey so rate limits and bans apply consistently on every web node.');

        $this->expectValue($f, 'web/secure/use_in_frontend', '1', self::HIGH, 'WEB-HTTPS-FE', 'HTTPS on storefront');
        $this->expectValue($f, 'web/secure/use_in_adminhtml', '1', self::HIGH, 'WEB-HTTPS-ADM', 'HTTPS in admin');
        $this->expectValue($f, 'web/cookie/cookie_httponly', '1', self::MEDIUM, 'WEB-HTTPONLY', 'HttpOnly cookies');
        $this->expectValue($f, 'dev/template/allow_symlink', '0', self::HIGH, 'DEV-SYMLINK', 'Template symlinks');
        $this->expectValue($f, 'dev/debug/template_hints_storefront', '0', self::MEDIUM, 'DEV-HINTS', 'Template hints');
        $this->expectValue($f, 'dev/static/sign', '1', self::LOW, 'DEV-SIGN', 'Static file signing');

        // --- Browser-side (skimming) --------------------------------------------------------------------
        $this->expectValue($f, 'csp/mode/storefront/report_only', '0', self::HIGH, 'CSP-FE',
            'CSP enforced on storefront (not report-only)');
        $this->expectValue($f, 'csp/mode/admin/report_only', '0', self::MEDIUM, 'CSP-ADM', 'CSP enforced in admin');
        $reportUri = (string)$this->scopeConfig->getValue('csp/mode/storefront/report_uri');
        $f[] = $this->finding($reportUri !== '' ? self::PASS : self::MEDIUM, 'CSP-REPORT', 'CSP violation reporting',
            $reportUri ?: 'no report_uri',
            'Set csp/mode/storefront/report_uri (and checkout) to a collector; PCI DSS 4.0.1 req. 6.4.3/11.6.1 require script inventory and tamper detection on payment pages.');

        $versionModule = $this->moduleManager->isEnabled('Magento_Version');
        $f[] = $this->finding($versionModule && !$this->config->isVersionDisclosureBlocked() ? self::LOW : self::PASS,
            'WEB-VERSION', '/magento_version disclosure', $versionModule ? 'module enabled' : 'disabled',
            'Disable Magento_Version or keep magesentinel_shield/waf/block_version_disclosure=1.');

        // --- MageSentinel Shield itself ----------------------------------------------------------------------
        $f[] = $this->finding($this->config->isEnabled() && !$this->config->isMonitorOnly() ? self::PASS : self::MEDIUM,
            'AEG-MODE', 'MageSentinel Shield enforcement', !$this->config->isEnabled() ? 'disabled' : ($this->config->isMonitorOnly() ? 'monitor only' : 'blocking'),
            'Run in monitor mode for a few days, review var/log/magesentinel.log, then switch to block.');
        $f[] = $this->finding($this->config->getAlertEmail() !== '' || $this->config->getWebhookUrl() !== '' ? self::PASS : self::MEDIUM,
            'AEG-ALERT', 'Security alert destination',
            $this->config->getAlertEmail() !== '' || $this->config->getWebhookUrl() !== '' ? 'configured' : 'admin inbox only',
            'Set magesentinel_shield/alerts/email and/or webhook_url so incidents reach a human 24/7.');

        $order = [self::CRITICAL => 0, self::HIGH => 1, self::MEDIUM => 2, self::LOW => 3, self::PASS => 4];
        usort($f, static fn ($a, $b) => $order[$a['severity']] <=> $order[$b['severity']]);
        return $f;
    }

    /**
     * Calls the core validator directly (bypassing the MageSentinel Shield plugin) with a GIF-headed "x.php".
     */
    private function isCoreVulnerableToPolyShell(): bool
    {
        try {
            $content = $this->imageContentFactory->create();
            $content->setName('magesentinel_probe.php');
            $content->setType('image/gif');
            $content->setBase64EncodedData(base64_encode(base64_decode('R0lGODlhAQABAAAAACw=') . "\x00\x01\x00\x00\x02\x00\x3b"));
            $validator = new ImageContentValidator();
            return (bool)$validator->isValid($content);
        } catch (\Throwable) {
            return false;
        }
    }

    private function findHotfixEvidence(string $root, string $id): string
    {
        $candidates = [$root . '/composer.json', $root . '/patches.json'];
        foreach (['/m2-hotfixes', '/patches', '/patches/composer', '/vendor/magento/quality-patches'] as $dir) {
            foreach (glob($root . $dir . '/*') ?: [] as $file) {
                $candidates[] = $file;
            }
        }
        foreach ($candidates as $file) {
            if (is_file($file) && (stripos(basename($file), $id) !== false
                || (filesize($file) < 5_000_000 && stripos((string)file_get_contents($file), $id) !== false))) {
                return 'found in ' . substr($file, strlen($root) + 1);
            }
        }
        return '';
    }

    private function getMode(): string
    {
        try {
            return $this->appState->getMode();
        } catch (\Throwable) {
            return 'unknown';
        }
    }

    private function expectValue(array &$f, string $path, string $expected, string $severity, string $code, string $title): void
    {
        $current = (string)$this->scopeConfig->getValue($path);
        $f[] = $this->finding($current === $expected ? self::PASS : $severity, $code, $title,
            $path . ' = ' . ($current === '' ? '(empty)' : $current), 'Set ' . $path . ' to ' . $expected . '.');
    }

    private function expectMax(array &$f, string $path, int $max, string $severity, string $code, string $title, int $min = 0): void
    {
        $current = (int)$this->scopeConfig->getValue($path);
        $ok = $current <= $max && $current >= $min;
        $f[] = $this->finding($ok ? self::PASS : $severity, $code, $title, $path . ' = ' . $current,
            'Set ' . $path . ' between ' . $min . ' and ' . $max . '.');
    }

    private function expectMin(array &$f, string $path, int $min, string $severity, string $code, string $title): void
    {
        $current = (int)$this->scopeConfig->getValue($path);
        $f[] = $this->finding($current >= $min ? self::PASS : $severity, $code, $title, $path . ' = ' . $current,
            'Set ' . $path . ' to at least ' . $min . '.');
    }

    /** @return array{severity:string, code:string, title:string, current:string, recommendation:string} */
    private function finding(string $severity, string $code, string $title, string $current, string $recommendation): array
    {
        return compact('severity', 'code', 'title', 'current', 'recommendation');
    }
}
