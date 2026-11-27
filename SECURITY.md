# Security policy

## Supported versions

Security fixes are applied to the latest released minor version. Users should
upgrade to the newest release rather than relying on long-term support branches.

## Reporting a vulnerability

Report suspected vulnerabilities privately through GitHub Security Advisories:

https://github.com/draarivpatel-ui/pydomaincage/security/advisories/new

Please report suspected vulnerabilities privately through the repository
security advisory interface when available. If that interface is unavailable,
open a minimal public issue asking for a private contact path and do not include
a proof of concept, exploit chain, secret, victim hostname, or production data.

Include the affected version, the input shape, the expected result, the actual
result, and whether the issue concerns validation bypass, resource consumption,
incorrect wildcard matching, homograph detection, or error-code stability.

## Scope notes

`pydomaincage` validates syntax and policy only. It does not resolve DNS and it
does not replace connect-time IP filtering, certificate chain validation,
application authentication, or authorization. Hostname validation must be one
layer in a complete egress, proxy, or onboarding control.
