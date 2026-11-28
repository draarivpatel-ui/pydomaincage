# pydomaincage

`pydomaincage` is a zero-dependency Python 3.9+ hostname and domain security
firewall. It validates strict DNS hostnames, IDNA and Punycode labels,
homograph and mixed-script spoofing, internal and special-use names, TLS SNI
values, certificate wildcards, allowlists, and HTTP `Host` or `:authority`
values.

The library is designed for SaaS custom-domain onboarding, OAuth and SSO
redirect allowlists, CORS origin checks, reverse proxies, certificate and SNI
routers, webhook egress controls, multi-tenant brand protection, and email
domain validation. It helps reduce exposure to CWE-20, CWE-297, CWE-451,
CWE-601, and CWE-918.

## Properties

- Pure Python, no runtime dependencies, typed with `py.typed`.
- Independent RFC 3492 Punycode encoder and decoder with strict overflow,
  scalar, ASCII, canonical form, and minimality checks.
- Strict RFC 1035, RFC 1123, RFC 5890, RFC 5891, RFC 5892, and RFC 6066
  oriented hostname processing.
- Unicode dot variant rejection, optional explicit normalization, trailing-dot
  confusion detection, empty-label rejection, and total wire-length bounds.
- Full control, whitespace, bidirectional format, invisible format, private
  use, noncharacter, and surrogate rejection.
- Latin, Cyrillic, Greek, Armenian, Cherokee, Hebrew, Arabic, Han, Hiragana,
  Katakana, Hangul, Devanagari, Common, and Inherited script classification.
- Mixed-script detection, whole-script Latin lookalike detection, invisible
  joiner context checks, confusable skeletons, and Damerau-Levenshtein
  typosquat distance.
- RFC 2606, RFC 6761, RFC 8375, reverse-DNS, internal-use, overlay-network,
  and cloud metadata hostname blocking.
- Dotted, integer, shorthand, octal, hexadecimal, bracketed, unbracketed, and
  IPv4-mapped IP literal recognition.
- Label-boundary exact and suffix matching plus strict RFC 6125 and RFC 9525
  style one-label wildcard matching.
- HTTP `Host` header port validation, userinfo rejection, CRLF detection,
  duplicate and conflicting header detection, and allowlist enforcement.
- Immutable policies, findings, and results backed by hidden field storage.
- Terminal-safe CLI output that neutralizes ANSI, C0, C1, Unicode format,
  bidirectional, and line-separator characters.

## Install for local development

```sh
python3 -m pip install .
```

For a source checkout without installation:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

## Quick start

```python
from pydomaincage import normalize_domain, parse_domain

print(normalize_domain("münchen.de"))
# xn--mnchen-3ya.de

result = parse_domain("xn--pypal-4ve.com")
print(result.ok)
# False
print([finding.code for finding in result.findings])
# mixed-script and visual-confusable findings
```

Strict normalization raises `DomainCageError` with a stable
`PYDOMAINCAGE_*` code when validation fails. `parse_domain` instead returns an
immutable result containing machine-readable findings.

```python
from pydomaincage import DomainCageError, normalize_domain

try:
    normalize_domain("127.0.0.1")
except DomainCageError as error:
    print(error.code)
    # PYDOMAINCAGE_IP_LITERAL
```

## Policies

Five immutable presets are exported:

- `STRICT_POLICY`: fail-closed hostname validation.
- `SNI_POLICY`: TLS SNI host_name validation where IP literals are forbidden.
- `TENANT_POLICY`: larger protected-domain capacity for SaaS tenant checks.
- `HOST_HEADER_POLICY`: ASCII-oriented HTTP Host and authority validation.
- `EMAIL_DOMAIN_POLICY`: strict domain validation requiring at least two labels.

Use `get_policy(name)` for a preset or `policy.replace(...)` for a validated
immutable copy:

```python
from pydomaincage import STRICT_POLICY, parse_domain

policy = STRICT_POLICY.replace(
    protected_domains=("paypal.com",),
    enforce_allowlist=True,
    allowlist=(".python.org", "python.org"),
)

result = parse_domain("login.paypal.com.attacker.tld", policy)
print(result.ok)
# False
```

Policy containers are copied at construction time. Later mutation of the
original list or tuple cannot change the immutable policy.

## IDNA and Punycode

```python
from pydomaincage import punycode_decode, punycode_encode, to_ascii, to_unicode

encoded = punycode_encode("münchen")
print(encoded)
# mnchen-3ya

print(punycode_decode(encoded))
# münchen

print(to_ascii("münchen.de"))
# xn--mnchen-3ya.de

print(to_unicode("xn--mnchen-3ya.de"))
# münchen.de
```

The Punycode layer is independent of Python's codec registry. It rejects
truncated variable-length integers, invalid digits, overflow, surrogate or
non-Unicode scalar values, non-ASCII input, ASCII-only output behind an ACE
prefix, and non-minimal Bootstring encodings.

## Homograph and brand protection

```python
from pydomaincage import assess_threat, confusable_skeleton, is_confusable_with

print(confusable_skeleton("pаypal"))
# paypal

print(is_confusable_with("xn--pypal-4ve.com", "paypal.com"))
# True

assessment = assess_threat(
    "login.paypal.com.attacker.tld",
    ["paypal.com"],
)
print(assessment.suspicious)
# True
```

The threat assessor detects exact visual-skeleton collisions, bounded
Damerau-Levenshtein typosquats, and protected domains embedded before an
attacker-controlled suffix. A proper subdomain of the protected domain is not
treated as impersonation by itself.

## Internal names and SSRF surface reduction

The strict policies block names such as:

- `localhost` and subdomains of `localhost`
- `.local`, `.internal`, `.home.arpa`, `.corp`, `.lan`, `.home`, `.localdomain`,
  `.intranet`, and `.private`
- `.invalid`, `.test`, `.example`, `.onion`, `.i2p`, and `.alt`
- `in-addr.arpa` and `ip6.arpa`
- `metadata`, `instance-data`, `metadata.google.internal`,
  `metadata.azure.internal`, `metadata.tencentyun.com`, and `metadata.packet.net`
- RFC 2606 documentation domains such as `example.com`, `example.net`, and
  `example.org`

Raw IPv4 and IPv6 literals are rejected where a DNS hostname is required. The
IPv4 recognizer understands dotted decimal, single integer, two-part and
three-part shorthand, legacy octal, and hexadecimal forms. IPv6 recognition
includes compressed, bracketed, and IPv4-mapped forms.

## Allowlists and TLS wildcards

```python
from pydomaincage import match_tls_wildcard, matches_allowlist

print(matches_allowlist("api.python.org", [".python.org"]))
# True

print(matches_allowlist("notpython.org", ["python.org"]))
# False

print(match_tls_wildcard("*.python.org", "api.python.org"))
# True

print(match_tls_wildcard("*.python.org", "deep.api.python.org"))
# False
```

Exact entries match exactly. Leading-dot entries match proper subdomains only.
Star-dot entries follow strict one-label wildcard semantics. Partial-label
wildcards such as `f*.python.org`, wildcards on single-label or public-suffix
parents such as `*.com` and `*.co.uk`, nested wildcards, and IDNA partial
wildcard forms are rejected.

Public-suffix decisions use a complete ASCII snapshot of the Public Suffix
List, including ICANN and private multi-tenant rules plus wildcard and
exception rule semantics. The embedded snapshot is version
`2026-11-28_07-14-22_UTC` at upstream commit
`a2d308560551fc115bc1ffcac4f68992748012c4`. The version, commit, and source URL
are exposed as `PUBLIC_SUFFIX_SNAPSHOT_VERSION`,
`PUBLIC_SUFFIX_SNAPSHOT_COMMIT`, and `PUBLIC_SUFFIX_SNAPSHOT_SOURCE`. Snapshot
data is distributed with the package and is licensed under the Mozilla Public
License 2.0, with the license text in `PSL-MPL-2.0.txt`. Update the data file
and these metadata constants together when refreshing the snapshot.

## HTTP Host and authority firewall

```python
from pydomaincage import audit_host_header

result = audit_host_header("www.python.org:443")
print(result.ok, result.normalized_host, result.port)
# True www.python.org 443

bad = audit_host_header(["a.python.org", "b.python.org"])
print([finding.code for finding in bad.findings])
# conflicting Host header finding
```

The auditor rejects empty and overflowing ports, leading-zero ports, userinfo,
whitespace, CRLF injection, duplicate values, conflicting values, URL material,
raw IP literals under the default policy, and hosts outside an optional
allowlist.

## CLI

```sh
pydomaincage audit www.python.org --json
pydomaincage normalize münchen.de
pydomaincage check-host www.python.org:443 --json
pydomaincage check-sni www.python.org
pydomaincage match-wildcard '*.python.org' www.python.org
pydomaincage check-confusable xn--pypal-4ve.com paypal.com
```

Every single-value command also accepts `-` or an omitted positional value for
bounded standard input. Standard input is read with a hard byte cap. At most
one terminal LF byte is treated as input framing; other whitespace remains part
of the hostile input and is validated rather than silently stripped.

Exit status is `0` for accepted input or a positive match, `1` for validation,
security, or negative-match results, and `2` for usage, policy, or local input
and output failures.

## Security model

`pydomaincage` is fail-closed by default. Validation is syntax-only and does
not perform network resolution. A syntactically valid public hostname can still
resolve to an internal address, so egress connectors must combine hostname
validation with DNS resolution pinning, connect-time IP range enforcement, and
redirect revalidation. This package deliberately performs no sockets, DNS
queries, subprocesses, or network I/O.

## Development

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
python3 examples/basic_usage.py
python3 examples/allowlist_and_wildcard.py
python3 examples/host_header_and_confusable.py
python3 -m build
python3 scripts/check_dist.py dist
```

The project supports Python 3.9 through 3.13 and has zero runtime dependencies.
