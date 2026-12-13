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
| **Rate limits** | Credential stuffing (per IP **and per account**), card testing (per IP **and per cart**), coupon guessing, account enumeration, registration, password-reset and contact spam, upload abuse, **guest order lookup brute force** (per IP and per order number), and GraphQL alias batching (many login or order lookups in one request). |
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
- Magento's reCAPTCHA modules (`Magento_ReCaptchaUi`, `Magento_ReCaptchaAdminUi`, `Magento_ReCaptchaFrontendUi`), which ship with 2.4.7+ and must stay enabled.
- Recommended: `ext-gd` (image re-encoding), `ext-intl` (Unicode normalisation), PHP-FPM, and Redis or Valkey for the cache.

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

## Guest order lookup protection

Magento's guest "Orders and Returns" form shows a full order (names, addresses, items) to anyone who supplies an
order number, a billing last name, and an email **or ZIP code**. ZIP codes have few possible values and order
numbers are sequential, so bots guess them at scale, often from many IPs. Every `sales/guest/*` page and the
GraphQL `guestOrder` query accept the same inputs. Shield offers three layers, which work together.

### 1. Rate limits (on by default)

| Limit | Default | Stops |
|---|---|---|
| Per IP (`ratelimit/order_lookup_*`) | 10 per 10 minutes | One machine trying many orders |
| Per order number, all IPs (`ratelimit/order_lookup_order_*`) | 5 per hour | Many IPs guessing the ZIP or last name of one order |

Batching many `guestOrder` lookups into one GraphQL request is blocked outright. Lookup spikes across the whole
site raise a campaign alert. The per-order limit counts attempts, so an attacker can use up an order's attempts
and lock out its real owner for an hour; that customer can use the emailed link below or sign in.

### 2. Emailed secure link (opt-in, recommended)

*Stores › Configuration › ReliantUs › MageSentinel Shield › Guest Order Lookup (Orders and Returns) › How Guests
View an Order › Email a secure link.*

The form then **never shows order data**. Whatever the visitor types, they get the same message: "If the details
match an order, we have emailed a secure link to the address on that order." Only if the order number, last
name and email or ZIP all match is a signed, expiring link sent, and always to the address already on the order,
never one typed into the form. Guessing therefore reveals nothing, and succeeding needs the customer's inbox.

- Covers the form and every `sales/guest/*` page, because they all call the same Magento method.
- Links are signed with a key derived from your encryption key and expire (default 30 minutes).
- The matching and email run **after the response is sent**, so response time cannot reveal a match. This
  needs PHP-FPM; under other setups a match takes noticeably longer to answer.
- At most one email per order every two minutes, so the form cannot be used to mail-bomb a customer.
- Trade-off: a customer who mistypes gets no email and no error. The message tells them to check their details
  and spam folder.

### 3. reCAPTCHA (opt-in)

Magento has no reCAPTCHA option for this form, so Shield adds one: *Stores › Configuration › Security › Google
reCAPTCHA Storefront › Enable for Guest Order Lookup*. Configure your reCAPTCHA keys there first. It is validated
on every `sales/guest/*` POST, not only the form's own page, so it cannot be bypassed by posting the same fields
to another guest page. If you embed Magento's "Orders and Returns" widget on other pages, those copies will not
show the CAPTCHA and their submissions will be rejected, so remove them or use the email-link mode.

reCAPTCHA slows bots; it does not stop a determined person or a solving service. The emailed link is the layer
that removes the exposure.

### Not covered

- **GraphQL `guestOrder` / `guestOrderByToken` (headless storefronts).** The link and CAPTCHA are part of the
  Magento-rendered pages, so GraphQL is protected by the rate limits only. If your storefront does not use it,
  block it at the edge.
- **Sequential order numbers** make guessing easier. Consider non-sequential numbering.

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
| Firewall, 1 MB request body | ~30–80 ms depending on content (bodies over `waf/max_body_bytes` are checked at the start and end; see benchmarks below) |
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

### Benchmarks

Measured on PHP 8.5.11 with OPcache, in a Docker container on a developer workstation (single NVMe disk),
against MariaDB 11.8 with a 1 GB InnoDB buffer pool. Your hardware will differ; the ratios between rows
should hold. State was held in memory, so Redis round-trips (typically 0.1–0.5 ms each on a local socket) are
not included.

**Firewall CPU per request** (`Gatekeeper::evaluate` end to end: inspection, classification and rate limits;
5,000 iterations, rotating client IPs):

| Request | JIT off | JIT on |
|---|---|---|
| GET home page | 78 µs | 55 µs |
| GET category with layered-navigation filters | 87 µs | 61 µs |
| POST add to cart (form) | 107 µs | 75 µs |
| POST GraphQL query (3 KB) | 184 µs | 149 µs |
| GET with a SQL injection payload (blocked) | 95 µs | 69 µs |

**Large request bodies** (unauthenticated, 100 iterations; cost grows faster than body size, and a blocked
body costs as much as an allowed one because the whole body is scanned first):

| Body | Cost per request |
|---|---|
| JSON, 50 KB | 2.3 ms |
| JSON, 256 KB | 11.5 ms |
| JSON, 1 MB | 82 ms |
| URL-encoded form, 1 MB | 67 ms |
| Random binary, 1 MB (blocked) | 31 ms |
| SQL injection at the end of a 1 MB body (blocked) | 77 ms |

Enabling the PHP JIT does not help large bodies (the time is spent in PCRE). If your store has no legitimate
large unauthenticated POST bodies, lower `waf/max_body_bytes` (128–256 KB is typical) and set
`client_max_body_size` in nginx or `LimitRequestBody` in Apache so oversized requests never reach PHP.

**Database under load** (10 million rows in `magesentinel_event`, about 6.5 GB, six times the buffer pool; a new
connection per operation, as in PHP-FPM):

| Operation | Result |
|---|---|
| Event insert at the default cap (5/s) | p50 24 ms, p99 27 ms |
| Event insert at 20 times the cap (100/s, 16 connections) | p50 25 ms, p99 56 ms, no lock waits or errors |
| Admin-login fingerprint count | at most 0.3 ms |
| Event insert at 5/s during a purge | p50 43 ms, p99 203 ms, no errors |
| Purge of old events | about 11,000 rows/s (5,000-row batches, median 170 ms) |
| Ban upsert at 50/s (200,000-row ban table) | p50 41 ms, p99 55 ms |
| Ban upsert at 50/s during `sync()` | p50 42 ms, p99 56 ms, max 60 ms |
| `sync()` of 100,000 active and 250,000 expired bans | 160 ms to load active bans (61 MB of PHP memory); expired bans deleted in 50 batches of at most 95 ms |

Event inserts take no contended locks (single-row, auto-commit, append-only) and are capped site-wide, so a
flood cannot turn into database load. Both purges use `ORDER BY` on the same index as their `WHERE` clause;
ordering the event purge by the primary key made MariaDB 11.8 filesort every expired row (about 21 s per
batch at 10 million rows, versus 0.17 s now).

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
