# Changelog

## 1.0.0

Initial release.

- Strict header name validation, header value sanitization, RFC 2047
  encoded-word encoding and auditing, duplicate security-sensitive header
  detection, folded-header injection detection, and SMTP smuggling detection
- Strict email address parser with display-name spoof detection, punycode
  decoding, Unicode script analysis, mixed-script detection, and immutable
  parsed results
- MIME boundary validation and hardened Content-Disposition filename
  sanitization
- Offline SPF, DMARC, and DKIM TXT record policy auditors
- Tuple-backed immutable `MailPolicy`, findings, parsed addresses, and audit
  reports
- Hardened CLI with JSON output, strict mode, bounded stdin reads, safe exit
  codes, and neutralized terminal output
