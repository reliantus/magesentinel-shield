# Security policy

MageSentinel Shield is security software, so we treat reports about it as a priority.

## Reporting a vulnerability

**Do not open a public issue.** Report privately through
[GitHub's private vulnerability reporting](https://github.com/reliantus/magesentinel-shield/security/advisories/new),
or email **admin@reliantus.digital** with "MageSentinel Shield security" in the subject.

Please include:

- the module version and the Magento / Adobe Commerce version
- what an attacker can achieve (for example a firewall bypass, a false negative on a known attack, or a flaw in the module itself)
- steps or a request that reproduces it

We aim to acknowledge reports within 3 business days and to agree a disclosure date with you.
Fixes are released as a new version and noted in [CHANGELOG.md](CHANGELOG.md).

## Scope

In scope: code in this repository, including firewall rules that can be bypassed by an encoding or
payload variant that a reasonable rule should catch.

Out of scope: vulnerabilities in Magento / Adobe Commerce itself. Report those to
[Adobe](https://helpx.adobe.com/security/alertus.html). Apply Adobe's security patches: this module
reduces risk but does not replace them.

## Supported versions

Only the latest release receives security fixes.
