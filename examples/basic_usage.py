"""Basic pymailcage usage example."""

from pymailcage import audit_headers, parse_email_address, sanitize_header_value


subject = sanitize_header_value("Quarterly report\r\n Bcc: attacker@example.test")
print(subject)

headers = audit_headers([
    ("From", "Example <security@example.com>"),
    ("Subject", subject),
])
print("headers safe:", headers.safe)

address = parse_email_address("User@EXAMPLE.COM")
print(address.normalized)
