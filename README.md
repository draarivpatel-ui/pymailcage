# pymailcage

`pymailcage` is a production-grade, zero-dependency email security library for
Python 3.9 through Python 3.13. It validates email headers and mailbox syntax,
neutralizes header injection and SMTP smuggling shapes, hardens MIME boundary
and attachment filename handling, detects Unicode and display-name spoofing,
and audits SPF, DMARC, and DKIM TXT records completely offline.

The package is intentionally strict. It is designed for mail ingestion,
contact forms, newsletter tools, ticketing systems, security pipelines, and
other software that must not pass attacker-controlled text into SMTP commands,
email headers, filesystem paths, or authentication policy decisions.

This repository does not assert that the package is already available on the
public Python Package Index. Build and test it from source until a release is
published by the maintainers.

## Why email needs a cage

Email input crosses several parser boundaries at once. A value that looks like
one harmless string to an application can become a new header, a new SMTP
command, a different sender, a filesystem path, or a misleading international
domain after another parser interprets it. `pymailcage` treats those boundaries
as one security problem:

- **Header injection, CWE-93.** CR, LF, NUL, C0 and C1 controls, Unicode line
  separators, bidirectional formatting controls, Unicode noncharacters, and
  unpaired surrogates are rejected. Folded-header injection such as a CR LF
  sequence followed by whitespace is reported separately from bare CR or LF
  line breaks.
- **SMTP smuggling.** Header text is checked for end-of-data dot breaks and
  embedded command shapes such as `MAIL FROM`, `RCPT TO`, `DATA`, `RSET`,
  `EHLO`, `HELO`, `QUIT`, `VRFY`, `EXPN`, and `NOOP`.
- **Duplicate sender semantics.** Repeating `From`, `Sender`, `Reply-To`,
  `Return-Path`, `Subject`, `Message-ID`, `Date`, `MIME-Version`, or
  `Content-Type` is rejected because different mail agents can choose
  different copies.
- **RFC 2047 encoded-word abuse.** Encoded-words are decoded offline with a
  strict character-set allowlist, canonical Base64 rules, Q-encoding rules,
  the 75 character limit, and a scan of the decoded plaintext. Malformed or
  hostile words are never trusted.
- **Mailbox parser differentials.** The strict address subset rejects quoted
  local parts, RFC 5322 comments, source routes, IP literal domains, numeric
  IP domains, repeated at signs, trailing dots, consecutive dots, and control
  or format characters. Local parts are limited to 64 octets, addresses to
  254 octets, and domain labels to 63 octets.
- **Homograph spoofing.** Punycode labels are decoded with strict round-trip
  validation. Unicode labels are normalized with NFC and analyzed with the
  standard library `unicodedata` module. Mixed-script labels and scripts with
  common Latin lookalikes, including Cyrillic, Greek, Armenian, and Cherokee,
  are reported.
- **Display-name spoofing.** A display name containing an email address that
  differs from the angle-bracket address is rejected by default. Malformed
  quoted strings, unsafe escapes, repeated angle brackets, encoded-word
  attacks, and bidirectional override text are detected.
- **MIME and attachment confusion.** Boundaries are constrained to a hardened
  printable subset. Filename sanitization removes path semantics, parameter
  metacharacters, terminal controls, non-ASCII text, Windows device names,
  trailing Windows dots and spaces, and executable extensions hidden behind
  harmless-looking earlier extensions.
- **Offline authentication policy linting.** SPF, DMARC, and DKIM records are
  parsed deterministically without DNS lookups. Weak policies, malformed
  syntax, excess SPF lookup mechanisms, broad CIDR ranges, partial DMARC
  enforcement, missing reporting addresses, revoked DKIM keys, weak RSA keys,
  SHA-1 use, and test mode are reported.

## Security model

The library is offline and deterministic. It never performs DNS, network, or
filesystem lookup as part of validation. All parsers have explicit byte, term,
header count, finding, and record limits. Audit APIs return immutable reports
instead of throwing for hostile input. Strict encoders and parsers raise
`MailCageError` with stable `PYMAILCAGE_*` codes. Raw `UnicodeEncodeError`,
`UnicodeDecodeError`, or `ValueError` exceptions are not part of the public
input-validation contract.

A warning does not make a report unsafe in the default policy. Use
`MailPolicy(strict=True)` or the CLI `--strict` flag when warnings must fail a
pipeline. Errors and critical findings are always unsafe.

## Install

Until the first PyPI release is published, install from a source checkout:

```sh
python3 -m pip install .
```

After release the intended command is:

```sh
python3 -m pip install pymailcage
```

The library has no runtime dependencies. Type information is included through
`py.typed`.

## Quick start

```python
from pymailcage import (
    audit_dmarc_record,
    audit_headers,
    audit_spf_record,
    parse_email_address,
    sanitize_header_value,
)

subject = sanitize_header_value("Hello\r\n Bcc: attacker@example.test")
assert "\r" not in subject and "\n" not in subject

report = audit_headers([
    ("From", "Example <security@example.com>"),
    ("Subject", "Quarterly report"),
])
assert report.safe

address = parse_email_address("User@EXAMPLE.COM")
assert address.normalized == "User@example.com"
assert address.canonical == "user@example.com"

spf = audit_spf_record("v=spf1 ip4:192.0.2.10 -all")
assert spf.safe

dmarc = audit_dmarc_record(
    "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
)
assert dmarc.safe
```

## API overview

### Headers

```python
from pymailcage import (
    audit_headers,
    encode_header_word,
    sanitize_header_value,
    validate_header_name,
)
```

- `validate_header_name(name, *, policy=None)` returns an immutable
  `AuditReport`. A valid report also carries the lowercase name in
  `report.normalized`.
- `sanitize_header_value(value, *, policy=None)` returns a single-line safe
  value. Controls become spaces, format and bidirectional controls are
  removed, malformed encoded-words become `[encoded-word-removed]`, and output
  is bounded.
- `encode_header_word(value, *, policy=None)` returns a strict
  `=?UTF-8?B?...?=` encoded-word or raises `MailCageError`. It never emits Q
  encoding and never splits the 75 character limit silently.
- `audit_headers(headers, *, policy=None)` accepts a raw header block, a
  mapping, or an iterable of `(name, value)` pairs. Iterables preserve
  duplicate headers so duplicates cannot be hidden by a mapping.

### Addresses

```python
from pymailcage import (
    normalize_email_address,
    parse_email_address,
    validate_email_address,
)
```

- `validate_email_address(value, *, policy=None)` returns a non-throwing
  `AuditReport` with findings and optional parsed structure.
- `parse_email_address(value, *, policy=None)` returns an immutable
  `ParsedAddress` or raises the first security-relevant `MailCageError`.
- `normalize_email_address(value, *, policy=None)` returns the normalized
  address. The local part case is preserved because local parts can be
  case-sensitive in principle; the domain is lowercase and Unicode labels are
  represented in punycode form.

### MIME hardening

```python
from pymailcage import (
    sanitize_content_disposition_filename,
    validate_mime_boundary,
)
```

`validate_mime_boundary` returns a non-throwing report. The filename
sanitizer returns an ASCII basename and never preserves directory components.
For example, `../../invoice.pdf.exe` becomes `invoice.pdf._exe`, so it no
longer ends in an executable extension.

### Offline DNS TXT policy audits

```python
from pymailcage import audit_dkim_record, audit_dmarc_record, audit_spf_record
```

These APIs lint a TXT record supplied by the caller. They do not resolve DNS.
This makes results deterministic and prevents validation itself from becoming
a network amplification or server-side request forgery primitive.

SPF understands `include`, `a`, `mx`, `ptr`, `ip4`, `ip6`, `exists`, `all`,
`redirect`, and `exp`. It counts lookup mechanisms against the RFC 7208 ten
lookup limit and validates IP addresses, CIDR lengths, domain shapes, macro
balance, deprecated `ptr`, duplicate mechanisms, unreachable terms, and weak
`all` qualifiers.

DMARC validates `v`, `p`, `sp`, `pct`, `adkim`, `aspf`, `rua`, `ruf`, `fo`,
`rf`, and `ri`. It flags monitoring-only enforcement, weaker subdomain
policy, partial percentage rollout, missing aggregate reporting, duplicate or
unknown tags, and malformed `mailto:` report URIs.

DKIM validates key record tags, canonical Base64, empty-key revocation,
service and test flags, SHA-1 use, and RSA key size. RSA keys are parsed from
either PKCS1 public-key DER or SubjectPublicKeyInfo DER. Ed25519 raw 32 byte
keys and standard SubjectPublicKeyInfo wrappers are recognized.

## Command line interface

```sh
pymailcage check-address 'User@EXAMPLE.COM'
pymailcage audit-headers < headers.txt
pymailcage audit-spf 'v=spf1 ip4:192.0.2.10 -all'
pymailcage audit-dmarc 'v=DMARC1; p=reject; rua=mailto:dmarc@example.com'
pymailcage audit-dkim 'v=DKIM1; k=rsa; p=...'
```

Every command reads standard input when the positional input is omitted or is
a single hyphen. `--json` emits deterministic ASCII JSON. `--strict` treats
warnings as unsafe. Exit status is `0` for safe input, `1` for unsafe input,
and `2` for usage or CLI errors. Terminal output neutralizes C0, C1,
bidirectional, malformed Unicode, and format controls before printing.

## Immutable policy

`MailPolicy` is tuple-backed and cannot be mutated by ordinary assignment or
by direct `object.__setattr__`. Use `replace` to derive a modified copy:

```python
from pymailcage import DEFAULT_POLICY, audit_headers

strict_policy = DEFAULT_POLICY.replace(strict=True, max_header_count=20)
report = audit_headers([("Subject", "hello")], policy=strict_policy)
```

Important limits include input bytes, header count, individual and total
header bytes, address input bytes, display-name bytes, filename bytes, record
length, record terms, SPF lookup count, encoded-word length, and maximum
reported findings.

## Error handling

```python
from pymailcage import MailCageError, normalize_email_address

try:
    normalize_email_address('bad input')
except MailCageError as exc:
    assert exc.code.startswith('PYMAILCAGE_')
    print(exc.code, exc.reason)
```

Audit APIs normally return findings instead of raising for hostile input.
Configuration mistakes, strict parser failures, and encoder failures raise
`MailCageError`.

## Development

Run the complete test suite:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
```

Build and inspect distributions:

```sh
python3 -m build
python3 scripts/check_dist.py
```

The test suite covers header injection, SMTP smuggling, RFC 2047 round trips,
mailbox syntax, display-name spoofing, Unicode homographs, MIME attacks,
offline SPF, DMARC, and DKIM linting, immutable policy behavior, resource
bounds, malformed UTF-8, unpaired surrogates, CLI behavior, packaging shape,
and repository hygiene.

## License

MIT. See `LICENSE`.
