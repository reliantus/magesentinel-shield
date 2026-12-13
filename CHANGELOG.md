# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/).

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
