"""Offline SPF, DMARC, and DKIM audit example."""

from pymailcage import audit_dmarc_record, audit_spf_record


spf = audit_spf_record("v=spf1 ip4:192.0.2.10 -all")
print("spf safe:", spf.safe, "lookups:", spf.stats["dns_lookups"])

dmarc = audit_dmarc_record("v=DMARC1; p=reject; rua=mailto:dmarc@example.com")
print("dmarc safe:", dmarc.safe, "policy:", dmarc.stats["policy"])
