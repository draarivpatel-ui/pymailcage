# Security policy

`pymailcage` is a security boundary library. Correctness bugs, parser
differentials, uncaught injection shapes, resource exhaustion, unsafe defaults,
and accidental network behavior are treated as security-relevant issues.

## Reporting

Until the public repository is published, report vulnerabilities through the
private channel used by the maintainers for this source tree. After public
release, use the GitHub private vulnerability reporting flow for the
repository rather than opening a public issue with exploit details.

Do not include live credentials, production mail content, or third-party
personal data in a report. A minimized input, expected result, actual result,
and affected version is enough.

## Scope

In scope:

- Header injection, SMTP smuggling, or duplicate-header bypasses
- Address parser confusion and display-name spoofing bypasses
- Unicode homograph or encoded-word validation bypasses
- MIME boundary or filename sanitizer bypasses
- Incorrect SPF, DMARC, or DKIM security conclusions
- Resource limits that can be bypassed
- Accidental runtime network or filesystem access
- Exceptions outside the typed `MailCageError` contract for malicious input

Out of scope:

- Whether a delivered message is authenticated by a live receiving server
- DNS availability, DNSSEC, or network threat models
- Content scanning for spam, malware, or phishing semantics beyond the parsers
  documented here

## Supported versions

The latest published minor release is supported. Version 1.0.0 is the initial
release series.
