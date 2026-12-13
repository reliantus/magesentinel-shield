# MageSentinel Shield

**Free, open-source in-store security for Adobe Commerce and Magento Open Source.**

[![CI](https://github.com/reliantus/magesentinel-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/reliantus/magesentinel-shield/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![PHP 8.3 | 8.4 | 8.5](https://img.shields.io/badge/PHP-8.3%20%7C%208.4%20%7C%208.5-777bb4.svg)
![Magento 2.4.7+](https://img.shields.io/badge/Magento-2.4.7%2B-f26322.svg)

MageSentinel Shield runs inside your store and blocks the attacks that hit Magento hardest: template
injection, malicious uploads, credential stuffing, card testing, and payment skimmers. It is a backstop for
when edge protection (CDN, WAF, bot management) is missing, misconfigured or bypassed.

It is built by [ReliantUs](https://reliantus.digital/), the team behind
[MageSentinel](https://magesentinel.reliantus.digital/), a security scanner for Adobe Commerce and Magento.

| | MageSentinel Shield (this module) | [MageSentinel scanner](https://magesentinel.reliantus.digital/) |
|---|---|---|
| Runs | Inside your store | From outside, like an attacker |
| Does | Blocks attacks, detects tampering, audits configuration | Finds missing patches, exposed files, skimmer indicators |
| Cost | Free, MIT licence | Free Quick Check; paid full scans and reports |

## Why application-layer protection

Attack tooling, increasingly driven by AI, goes after the gaps edge filters leave. It rewrites payloads until a
WAF stops recognising them, rotates through residential IPs, imitates legitimate shopping agents, and probes
slowly so no single request looks bad. Shield is designed for those patterns:

- It **decodes input before matching** (layered URL encoding, `\u` / `\x` escapes, HTML entities, full-width
  Unicode, comment splitting), so a disguised payload reduces to the same form as the original.
- It **limits sensitive actions per account and per cart**, not only per IP, so rotating IPs does not help.
- It **adds up evidence per IP** across requests and bans slow probing once it crosses a threshold.
- It **watches site-wide rates**, so a distributed attack that stays under every per-IP limit still raises an alert.

## Features

| Layer | What it stops |
|---|---|
| **Request firewall** | Template-directive injection (StyleSmuggler, CosmicSting and TrojanOrders-style chains), PHP and log poisoning, XXE, path traversal and stream wrappers, PHP object injection, SQL injection, skimmer XSS and SVG loaders, command injection, out-of-band callback domains, scanners and recon probes. Covers storefront, REST, SOAP and GraphQL. |
| **Upload guard** | PolyShell-class uploads (CVE-2026-48356): image-only extensions matched to the real file type, double and executable extensions, embedded-code scan, and **re-encoding** of guest and customer images so nothing can hide in them. Rejects anything it cannot verify. |
| **Log-poisoning protection** | Strips `<?` and `{{` from every Magento log entry, breaking "write a payload to a log, render it later" chains. |
| **Rate limits** | Credential stuffing (per IP **and per account**), card testing (per IP **and per cart**), coupon guessing, account enumeration, registration, password-reset and contact spam, upload abuse, and GraphQL alias batching (many login attempts in one request). |
| **Campaign alerts** | Alerts when login, payment, registration, password-reset or coupon traffic spikes across the whole site. |
| **Threat score and auto-ban** | Scores each IP across requests and applies a time-limited ban at the threshold. |
| **Admin protection** | Optional IP allowlist (everyone else gets a 404), alerts on admin login from a new IP, scoring of failed logins, and an alert when an admin user is created. |
| **Integrity monitoring** | Webshells and polyglots in `pub/media`, rogue `.htaccess` files, unexpected PHP in the web root, changed bootstrap files, changed checkout JavaScript, scripts injected into configuration, CMS, layout updates or email templates, and new admin users or integrations. |
| **Security headers** | HSTS, `nosniff`, Referrer-Policy, Permissions-Policy and COOP; removes `X-Powered-By`. |
| **Posture audit** | One command that reviews 2FA, the admin path, deploy mode, CSP, reCAPTCHA, API exposure, file permissions, patch evidence and more, and probes the core upload validator for PolyShell. |
| **Alerts** | Admin inbox, email, and an HTTPS webhook compatible with Slack and Teams. |

## Requirements

- Adobe Commerce or Magento Open Source **2.4.7 or later**. Tested on 2.4.9; 2.4.7 and 2.4.8 are expected to work.
- PHP 8.3, 8.4 or 8.5.
- Recommended: `ext-gd` (image re-encoding), `ext-intl` (Unicode normalisation), and Redis or Valkey for the cache.

## Installation

### Composer (recommended)

```bash
composer config repositories.magesentinel-shield vcs https://github.com/reliantus/magesentinel-shield
composer require reliantus/module-magesentinel-shield
bin/magento module:enable ReliantUs_MageSentinelShield
bin/magento setup:upgrade
bin/magento setup:di:compile        # production mode only
bin/magento cache:flush
```

### Manual

Download the latest release and extract it to `app/code/ReliantUs/MageSentinelShield`, then run the
`bin/magento` commands above.

### First steps

```bash
bin/magento magesentinel:audit                 # review your store's security posture
bin/magento magesentinel:scan --baseline       # record the current state as trusted
```

Only create the baseline once you are confident the store is clean. Anything already present is treated as
trusted. If in doubt, run a [MageSentinel scan](https://magesentinel.reliantus.digital/) first.

## Recommended rollout

1. **Configure proxies first.** In *Stores › Configuration › ReliantUs › MageSentinel Shield › General*, add
   your CDN's IP ranges (Fastly, Cloudflare, Akamai) to *Trusted Proxies* and set the client IP header.
   Otherwise every visitor appears to come from the CDN and rate limits will throttle everyone. Private
   ranges (load balancers, Docker networks) are trusted by default.
2. Set **Mode** to **Monitor** for 3–7 days. Review `bin/magento magesentinel:events` and
   `var/log/magesentinel.log`, and add monitoring, ERP and payment-callback IPs to *Never Block IPs*.
3. Switch **Mode** to **Block**.
4. Set an alert email or webhook.
5. After each verified deploy, run `bin/magento magesentinel:scan --baseline`.

## CLI

| Command | Purpose |
|---|---|
| `magesentinel:audit [--json] [--fail-on=HIGH]` | Security posture audit. `--fail-on` makes it usable as a CI/CD gate. |
| `magesentinel:scan [--baseline] [--no-alert]` | Integrity scan |
| `magesentinel:ban list\|add\|remove <ip> [-d seconds] [-r reason]` | Manage IP bans |
| `magesentinel:events [--ip=…] [--limit=…]` | Recent security events |

## Recovery

- **Locked out of the admin by the IP allowlist:**
  `bin/magento config:set magesentinel_shield/admin/ip_allowlist "" && bin/magento cache:flush`
- **Unban an IP:** `bin/magento magesentinel:ban remove 203.0.113.7`
- **Emergency disable:**
  `bin/magento config:set magesentinel_shield/general/enabled 0 && bin/magento cache:flush`

## Performance

Measured on PHP 8.5 with OPcache:

| Path | Cost |
|---|---|
| Firewall, typical page, checkout or GraphQL request | 0.02–0.04 ms |
| Firewall, 1 MB request body | ~28 ms (bodies over `waf/max_body_bytes` are checked at the start and end) |
| Firewall, 1 MB body from an admin or integration token | ~1.7 ms (64 KB window) |
| Cache or Redis per normal request | 1 read (ban check); counters only on sensitive actions |
| Database per normal request | none |

- **Database writes** happen only for security events: at most one row per IP, rule and action per minute,
  and at most 300 a minute site-wide (`retention/max_db_events_per_minute`). Events over the cap go to
  `var/log/magesentinel.log`, plus one summary row per minute. Old events are deleted in batches of 5,000.
- **Integrity scan:** hourly by default. On large catalogues, move it off-peak (`integrity/scan_schedule`)
  and optionally point its read-only queries at a read replica (`integrity/db_connection`, the name of a
  `db/connection` entry in `env.php`).
- **Image re-encoding** uses about 4–5 bytes of memory per pixel; `upload/max_megapixels` defaults to 16.
- **Full-page cache:** with Varnish or a CDN, cached pages never reach PHP, so they cost nothing and are not
  checked by Shield. With Magento's built-in cache, Shield runs before the cache lookup so banned IPs are
  refused even on cached pages.

## Shared state (Redis / Valkey)

Counters, scores, bans and alert throttles live in a small state store. With Redis or Valkey, counters update
atomically, so simultaneous requests cannot undercount, and all web nodes share them. Without Redis, Shield
uses the Magento cache backend without cache tags. That works, but counters are approximate under heavy load.

By default Shield reuses the Redis settings of your default cache. To use a dedicated server, or to force the
cache backend, add this to `app/etc/env.php`:

```php
'magesentinel_shield' => [
    'state' => [
        'backend' => 'auto',              // auto | redis | cache
        'redis' => ['server' => 'valkey', 'port' => 6379, 'database' => 4, 'password' => ''],
    ],
],
```

Redis Cluster and Sentinel need an explicit `redis` entry pointing at a single endpoint, such as a proxy. If
Redis becomes unreachable, requests carry on using the cache backend and the failure is logged once.

## Design notes

- **Fails open for availability:** an internal error in the request guard is logged and the request
  continues, so a bug cannot take the store down. The upload guard is the exception and fails closed.
- **Inert storage:** block responses never echo input and do not name the product. Everything stored is
  sanitised, so the module cannot itself become a log-poisoning vehicle.
- **Trusted callers:** authenticated admin and integration API calls skip the template and XSS rules and
  the rate limits, because ERPs and PIMs legitimately send `{{media}}` / `{{widget}}` HTML. Their request
  body is checked over a smaller window (`waf/trusted_max_body_bytes`, default 64 KB; 0 skips the body).
- **Extending:** add integrity checks through DI
  (`ReliantUs\MageSentinelShield\Model\Integrity\Scanner` → `checks`) and firewall rules in
  `Model/Inspector/SignatureLibrary.php`.

## FAQ

**Does this replace Adobe's security patches?**
No. Shield reduces risk and detects compromise, but the only fix for a core vulnerability is the patch.
Apply every Adobe security bulletin.

**Does it replace a CDN WAF or bot manager?**
No. It is a second layer inside Magento for whatever gets past the edge, or for stores without one.

**Will it block real customers?**
The rules are tuned against ordinary shopper input (product names, addresses with apostrophes, GraphQL
product queries) and covered by tests. Start in Monitor mode to confirm on your own traffic.

**Does it send data anywhere?**
No. Nothing leaves your server unless you configure an alert email or webhook.

## Need help?

- **Bugs and false positives:** [open an issue](https://github.com/reliantus/magesentinel-shield/issues).
- **Security vulnerabilities in this module:** see [SECURITY.md](SECURITY.md). Please do not open a public issue.
- **Outside-in scan of your store:** [MageSentinel](https://magesentinel.reliantus.digital/).
- **Patching, hardening and skimmer cleanup** by certified Adobe Commerce engineers:
  [ReliantUs](https://reliantus.digital/).

## Contributing

Pull requests are welcome. Please add a test for any new firewall rule, including at least one benign input
that must not match, and run the unit tests:

```bash
composer config repositories.mageos composer https://mirror.mage-os.org/
composer install
vendor/bin/phpunit
```

## Licence

[MIT](LICENSE) © 2026 ReliantUs Pty Ltd. Magento and Adobe Commerce are trademarks of Adobe Inc. This project
is not affiliated with or endorsed by Adobe.
