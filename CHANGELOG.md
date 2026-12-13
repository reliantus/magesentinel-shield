# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.16] - 2026-12-13

### Fixed
- The event purge ordered by `event_id` while filtering on `created_at`, which made MariaDB 11.8 range-scan the
  `created_at` index and filesort every expired row: about 21 s per 5,000-row batch on a 10 million row table.
  It now orders by `created_at` (about 0.17 s per batch).
- `BanManager::sync()` removed expired bans with one unbatched `DELETE`. It now deletes in batches of 5,000 with
  a short pause (`BanManager::purgeExpired()`), so a ban table bloated by a distributed attack cannot hold a
  long range lock against concurrent ban inserts.

### Documentation
- README: added measured firewall, large-body and database-under-load benchmarks.

## [1.0.15] - 2026-12-13

### Fixed
- Per-account login throttling (the defence against IP-rotating credential stuffing) was skipped for most
  GraphQL login spellings: a GraphQL block string, a variable with any name other than `$email`/`$username`,
  `variables` sent as a JSON string, a value supplied by a variable default, a `\u` escape in the literal, or an
  email over 254 characters all produced no account key, while Magento resolved them to the same customer.
  The argument is now resolved from literals, block strings, variables (by name, from the JSON-string form,
  and from declared defaults), with an email-shaped-value fallback. The same resolution now feeds the cart and
  guest-order keys.
- Account keys are folded for case, accents and padding (`jane@`, `JANE@`, `jané@` share one counter), since
  the database collation Magento runs on can resolve those spellings to a single customer.

## [1.0.14] - 2026-12-13

### Fixed
- Body-inspection bypass: raw request bodies were skipped whenever the Content-Type header merely *contained*
  the text `multipart/form-data`, so `application/json; x=multipart/form-data` switched off every body
  signature while GraphQL still parsed the body as JSON. The media type itself is now compared.
- Payloads in form field *names* escaped every keyword rule: PHP rewrites spaces and dots in field names to
  `_` before the request reaches `$_POST`, so `<?php system(`, `{{block class=...}}` and `UNION SELECT` used as a
  field name no longer matched. The raw body of urlencoded posts is now scanned alongside `$_POST`.

## [1.0.13] - 2026-12-13

### Fixed
- Firewall bypass via encoded payloads: a serialized PHP object, PHP tag or template directive wrapped in
  base64, base64url, hex or gzip/zlib (the form a cookie or API field takes when the application decodes it
  before `unserialize()`, as in the Mirasvit Cache Warmer CVE-2026-45247 class) matched no signature. The
  normalizer now decodes such tokens (bounded in size, count and depth) and scans the readable result too.
- JSON-escaped quotes (`O:8:\"stdClass\"`) hid a serialized object inside any JSON REST/GraphQL field from
  `DES-001`; JSON `\"` and `\/` escapes are now unescaped before matching.

## [1.0.12] - 2026-12-13

### Added
- New `TPL-003` firewall signature for StyleSmuggler (CVE-2026-75650) stage 2: the `styles[first]`,
  `styles[generatorClass]`, `styles[second]` and `styles[with_resolved]` parameters (query, form or JSON
  body) that make the template layer include a planted `var/report/` file were not matched by any rule.
- New `report_files` integrity check: flags PHP open tags inside `var/report/` crash reports - the
  StyleSmuggler stage 1 payload - including on stores that have since been patched, since patching does not
  remove an already-planted file.

## [1.0.11] - 2026-12-13

### Added
- New `enabled_modules` integrity check: a full attacker-installed module - its own controller, observer
  or `crontab.xml` job, reached through Magento's normal routing rather than a bare file under `pub/` -
  was invisible to every existing check, since nothing tracked *which modules are enabled* at all. A
  newly-enabled module now drift-detects as `[NEW]`.

## [1.0.10] - 2026-12-13

### Fixed
- Every rate limit, threat score and ban was keyed on the exact client IP, `/128` included for IPv6.
  A residential or mobile ISP routinely delegates a whole `/64` to one customer, who can freely pick
  any address inside it per request (IPv6 privacy extensions do this automatically), getting a fresh
  identity for every bucket at once. `ClientIp::resolve()` now collapses IPv6 addresses to their `/64`
  network before anything keys on them; IPv4 is unchanged.

## [1.0.9] - 2026-12-13

### Fixed
- Magento's TwoFactorAuth module exposes a separate, "anonymous"-resource REST route per 2FA provider
  (`/v1/tfa/provider/{google,authy,duo_security,u2fkey}/...`: authenticate, verify, send-token, configure,
  activate), each taking a username+password and, for most, an OTP/passcode - a second path to an admin
  access token, and a password oracle even where it isn't. None of it matched the existing
  `/v1/integration/admin/token` rate limit, so a stolen or guessed admin password let an attacker
  brute-force the six-digit OTP completely unthrottled. Every `/v1/tfa/provider/*` POST now shares the
  `login` rate-limit bucket.

## [1.0.8] - 2026-12-13

### Fixed
- `GQL-003` (GraphQL schema introspection reconnaissance signal) only matched the literal `__schema`
  field. An attacker could walk the whole schema just as effectively one type at a time with
  `__type(name: "X")` and generate zero signal. Now matches `__type` too, with a word boundary so the
  ubiquitous, benign `__typename` meta-field used in virtually every real query is never flagged.

## [1.0.7] - 2026-12-13

### Fixed
- WAF bypass: `RequestInspector` kept only a head slice and a tail slice of a request body larger than
  the configured `waf/max_body_bytes`, leaving the middle entirely unscanned. A payload positioned in
  that gap bypassed every signature rule while the same payload at the start or end was still caught -
  reachable over the REST API, which (unlike GraphQL) has no tight body-size ceiling of its own. Oversized
  bodies are now split into overlapping, max-sized chunks covering the whole body, so no byte goes unscanned.

## [1.0.6] - 2026-12-13

### Fixed
- `checkout_static_js` integrity drift detection only ever tracked a hardcoded list of Magento-branded module
  namespaces (`Magento_Checkout`, `Magento_Payment`, `Magento_Paypal`, etc.), so a store's actual payment
  gateway module - Stripe, Adyen, Authorize.net or any other non-Magento-branded extension - had zero
  coverage on its deployed checkout JS. Tracked modules are now discovered dynamically via
  `PackageInfo::getRequiredBy()` against `magento/module-payment`, `module-checkout`, `module-vault` and
  `module-quote`, so any module declaring a dependency on one of those is tracked automatically, Magento-core
  or third-party alike.

## [1.0.5] - 2026-12-13

### Fixed
- Blocking a `/graphql` request (a WAF signature hit, a rate limit, a ban, alias batching) threw an uncaught
  TypeError and reached the client as a bare HTTP 500 instead of a clean JSON error. The protection itself still
  applied - the blocked request's resolver never ran - but the crash was noisy and gave away that a WAF was
  present. `Magento\GraphQl\Controller\GraphQl::dispatch()` declares a native `: ResponseInterface` return
  type that a `Controller\Result\Raw` block response does not satisfy; the block response is now built on the
  request's own `Response\Http` object instead, which satisfies it on every route, GraphQL included.
- WAF bypass: on the query-string surface, a keyword signature that requires real whitespace (`\s+`)
  between tokens - the SQL injection OR/AND and UNION...SELECT branches, and the command-injection tool-name
  branches - could be dodged by encoding every space as a literal `+` instead of `%20`. A query string is
  form-encoded, so PHP's own `$_GET` parsing (and the application) treats `+` as a space either way; only the
  WAF's own decoding (`rawurldecode()`, which leaves `+` untouched) treated them differently.

## [1.0.3] - 2026-12-13

### Changed
- Renamed the two audit finding IDs left over from the Aegis name: `AEG-MODE` is now `SHD-MODE` and `AEG-ALERT` is
  now `SHD-ALERT`. Update any script that matches on the old IDs in `magesentinel:audit --json` output.

## [1.0.2] - 2026-12-13

### Fixed
- Fatal error ("Call to undefined method ... getRequest()") on storefront pages served by controllers that do not
  extend `Magento\Framework\App\Action\Action`. The guest order lookup reCAPTCHA observer called `getRequest()`
  on the controller for every `controller_action_predispatch` event; it now uses the event's request. This broke
  the emailed secure link (`magesentinel/order/access`), which returned HTTP 500.

## [1.0.1] - 2026-12-12

### Added
- Guest order lookup brute-force protection: limits per IP and per order number (across all IPs) for the
  Orders and Returns form, every `sales/guest/*` page and GraphQL `guestOrder` / `guestOrderByToken`, including
  blocking of batched `guestOrder` lookups and campaign alerts.
- Optional "email a secure link" mode for guest order lookup: the form always gives the same answer and emails a
  signed, expiring link to the address on the matching order, so guessing reveals no order data.
- reCAPTCHA support for the guest order lookup form (Magento has none), enforced on every `sales/guest/*` POST.
- Audit findings for the guest order lookup setting and its reCAPTCHA coverage.

## [1.0.0] - 2026-12-12

First public release.

### Added
- Request firewall that decodes before matching: URL encoding, JSON `\u` escapes, HTML entities, full-width
  Unicode and comment splitting. Rules cover template injection (StyleSmuggler / CVE-2026-75650 class), PHP
  injection, XXE, path traversal, object injection, SQL injection, XSS / SVG skimmer loaders, command injection
  and out-of-band callbacks.
- Upload guard against PolyShell (CVE-2026-48356) class attacks: image-only extensions, content checks, and
  re-encoding of untrusted images with GD.
- Log-poisoning protection on every Magento logger.
- Rate limits per IP, per account and per cart for login, registration, password reset, payment, coupons,
  account enumeration, contact/review spam, uploads and cart actions, including GraphQL alias batching.
- Site-wide campaign alerts for distributed credential stuffing and card testing.
- Threat scoring with automatic, time-limited IP bans.
- Admin protection: IP allowlist, new-IP login alerts and new-admin alerts.
- Integrity monitoring: webshells and polyglots in media, rogue `.htaccess`, changed checkout JavaScript, scripts
  injected into configuration, CMS, layout updates or email templates, and new admin users or integrations.
- Security posture audit (`bin/magento magesentinel:audit`).
- Alerts to the admin inbox, email and an HTTPS webhook (Slack / Teams compatible).
- Atomic Redis / Valkey state store with an untagged cache fallback.
- Site-wide cap on security events written to the database, batched cleanup, and an optional read-replica
  connection and configurable schedule for the integrity scan.
