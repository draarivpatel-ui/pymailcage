"""Offline SPF policy parser and linter tests."""

from __future__ import annotations

import unittest

from pymailcage import DEFAULT_POLICY, audit_spf_record
from pymailcage.errors import (
    INVALID_UTF8,
    SPF_ALL_NEUTRAL,
    SPF_ALL_PASS,
    SPF_ALL_SOFTFAIL,
    SPF_BROAD_CIDR,
    SPF_DEPRECATED_PTR,
    SPF_DOMAIN_INVALID,
    SPF_DUPLICATE_MECHANISM,
    SPF_IP_INVALID,
    SPF_LOOKUP_LIMIT,
    SPF_MACRO_PRESENT,
    SPF_MECHANISM_INVALID,
    SPF_NO_ALL_OR_REDIRECT,
    SPF_RECORD_INVALID,
    SPF_REDIRECT_WITH_ALL,
    SPF_UNKNOWN_MODIFIER,
    SPF_UNREACHABLE_AFTER_ALL,
    SPF_VERSION_INVALID,
)
from helpers import add_test, codes, stable_id


class TestSpfCore(unittest.TestCase):
    def assertHas(self, report, code):
        self.assertIn(code, codes(report))

    def test_minimal_reject_all_safe(self):
        report = audit_spf_record('v=spf1 -all')
        self.assertTrue(report.safe)
        self.assertEqual(report.findings, ())
        self.assertEqual(report.stats['dns_lookups'], 0)

    def test_common_strict_record_safe(self):
        report = audit_spf_record('v=spf1 ip4:192.0.2.10 include:mail.example.com -all')
        self.assertTrue(report.safe)
        self.assertEqual(report.stats['dns_lookups'], 1)

    def test_missing_version_rejected(self):
        report = audit_spf_record('ip4:192.0.2.1 -all')
        self.assertHas(report, SPF_VERSION_INVALID)

    def test_uppercase_version_rejected_but_audited(self):
        report = audit_spf_record('V=SPF1 -all')
        self.assertHas(report, SPF_VERSION_INVALID)

    def test_duplicate_version_rejected(self):
        report = audit_spf_record('v=spf1 v=spf1 -all')
        self.assertHas(report, SPF_VERSION_INVALID)

    def test_empty_record_rejected(self):
        report = audit_spf_record('')
        self.assertHas(report, SPF_VERSION_INVALID)

    def test_plus_all_critical(self):
        report = audit_spf_record('v=spf1 +all')
        self.assertHas(report, SPF_ALL_PASS)
        self.assertFalse(report.safe)
        self.assertEqual(report.risk, 'critical')

    def test_neutral_all_error(self):
        report = audit_spf_record('v=spf1 ?all')
        self.assertHas(report, SPF_ALL_NEUTRAL)
        self.assertFalse(report.safe)

    def test_softfail_all_warning(self):
        report = audit_spf_record('v=spf1 ~all')
        self.assertHas(report, SPF_ALL_SOFTFAIL)
        self.assertTrue(report.safe)
        strict = audit_spf_record('v=spf1 ~all', policy=DEFAULT_POLICY.replace(strict=True))
        self.assertFalse(strict.safe)

    def test_missing_all_or_redirect_warning(self):
        report = audit_spf_record('v=spf1 ip4:192.0.2.1')
        self.assertHas(report, SPF_NO_ALL_OR_REDIRECT)
        self.assertTrue(report.safe)

    def test_ptr_deprecated(self):
        report = audit_spf_record('v=spf1 ptr -all')
        self.assertHas(report, SPF_DEPRECATED_PTR)
        self.assertEqual(report.stats['dns_lookups'], 1)

    def test_lookup_limit_boundary(self):
        ten = 'v=spf1 ' + ' '.join('include:s%d.example.com' % i for i in range(10)) + ' -all'
        self.assertTrue(audit_spf_record(ten).safe)
        eleven = 'v=spf1 ' + ' '.join('include:s%d.example.com' % i for i in range(11)) + ' -all'
        report = audit_spf_record(eleven)
        self.assertHas(report, SPF_LOOKUP_LIMIT)
        self.assertEqual(report.stats['dns_lookups'], 11)

    def test_redirect_counts_lookup(self):
        report = audit_spf_record('v=spf1 redirect=example.com')
        self.assertEqual(report.stats['dns_lookups'], 1)
        self.assertTrue(report.safe)

    def test_redirect_with_all_warning(self):
        report = audit_spf_record('v=spf1 -all redirect=example.com')
        self.assertHas(report, SPF_REDIRECT_WITH_ALL)

    def test_unreachable_after_all_warning(self):
        report = audit_spf_record('v=spf1 -all ip4:192.0.2.1')
        self.assertHas(report, SPF_UNREACHABLE_AFTER_ALL)

    def test_duplicate_mechanism_warning(self):
        report = audit_spf_record('v=spf1 ip4:192.0.2.1 ip4:192.0.2.1 -all')
        self.assertHas(report, SPF_DUPLICATE_MECHANISM)

    def test_unknown_modifier_warning(self):
        report = audit_spf_record('v=spf1 unknown=example.com -all')
        self.assertHas(report, SPF_UNKNOWN_MODIFIER)

    def test_duplicate_redirect_error(self):
        report = audit_spf_record('v=spf1 redirect=a.example redirect=b.example')
        self.assertFalse(report.safe)

    def test_macro_valid_but_marked_offline_unexpandable(self):
        report = audit_spf_record('v=spf1 exists:%{i}._spf.example.com -all')
        self.assertHas(report, SPF_MACRO_PRESENT)
        self.assertTrue(report.safe)

    def test_macro_unbalanced_rejected(self):
        report = audit_spf_record('v=spf1 exists:%{i._spf.example.com -all')
        self.assertHas(report, SPF_DOMAIN_INVALID)

    def test_domain_underscore_rejected(self):
        report = audit_spf_record('v=spf1 include:bad_domain.example -all')
        self.assertHas(report, SPF_DOMAIN_INVALID)

    def test_nonascii_rejected(self):
        report = audit_spf_record('v=spf1 include:exämple.com -all')
        self.assertHas(report, SPF_RECORD_INVALID)

    def test_control_rejected(self):
        report = audit_spf_record('v=spf1 ip4:192.0.2.1\x00 -all')
        self.assertFalse(report.safe)

    def test_malformed_utf8_bytes_typed(self):
        report = audit_spf_record(b'v=spf1 \xff-all')
        self.assertIn(INVALID_UTF8, codes(report))

    def test_term_limit(self):
        policy = DEFAULT_POLICY.replace(max_record_terms=3)
        report = audit_spf_record('v=spf1 a mx include:x.example -all', policy=policy)
        self.assertHas(report, SPF_RECORD_INVALID)

    def test_record_length_limit(self):
        policy = DEFAULT_POLICY.replace(max_record_length=8)
        report = audit_spf_record('v=spf1 -all', policy=policy)
        self.assertHas(report, SPF_RECORD_INVALID)

    def test_a_empty_domain_colon_rejected(self):
        report = audit_spf_record('v=spf1 a:/24 -all')
        self.assertHas(report, SPF_MECHANISM_INVALID)

    def test_mx_empty_domain_colon_rejected(self):
        report = audit_spf_record('v=spf1 mx:/24 -all')
        self.assertHas(report, SPF_MECHANISM_INVALID)

    def test_ptr_without_domain_valid_shape(self):
        report = audit_spf_record('v=spf1 ptr -all')
        self.assertNotIn(SPF_DOMAIN_INVALID, codes(report))

    def test_exp_modifier_valid(self):
        report = audit_spf_record('v=spf1 -all exp=explain.example.com')
        self.assertTrue(report.valid)

    def test_invalid_literal_outside_macro_rejected(self):
        report = audit_spf_record('v=spf1 exists:bad@domain.%{i}.example.com -all')
        self.assertHas(report, SPF_DOMAIN_INVALID)

    def test_slash_inside_macro_is_not_cidr_separator(self):
        report = audit_spf_record('v=spf1 a:%{d/}/24 -all')
        self.assertNotIn(SPF_MECHANISM_INVALID, codes(report))

    def test_oversized_cidr_digits_fail_closed_without_exception(self):
        policy = DEFAULT_POLICY.replace(max_record_length=10000)
        prefix = '9' * 5000
        report = audit_spf_record('v=spf1 ip4:192.0.2.1/' + prefix + ' -all', policy=policy)
        self.assertHas(report, SPF_IP_INVALID)
        mechanism = audit_spf_record('v=spf1 a/' + prefix + ' -all', policy=policy)
        self.assertHas(mechanism, SPF_MECHANISM_INVALID)


class TestGeneratedSpfMatrices(unittest.TestCase):
    pass


def _valid_mechanism(term):
    def test(self):
        report = audit_spf_record('v=spf1 ' + term + ' -all')
        self.assertTrue(report.valid, (term, [(x.code, x.message) for x in report.findings]))
    return test


for _term in (
    'a', 'a/32', 'a/24//64', 'a:example.com', 'a:example.com/24', 'mx', 'mx/24', 'mx:example.com//64',
    'include:example.com', 'exists:example.com', 'ip4:192.0.2.1', 'ip4:192.0.2.0/24', 'ip6:2001:db8::1',
    'ip6:2001:db8::/32', 'ptr', 'ptr:example.com', '+a', '-mx', '~include:example.com', '?exists:example.com',
):
    add_test(TestGeneratedSpfMatrices, 'test_valid_mechanism_' + str(stable_id(_term) % 100000), _valid_mechanism(_term))


def _invalid_mechanism(term):
    def test(self):
        report = audit_spf_record('v=spf1 ' + term + ' -all')
        self.assertFalse(report.valid)
    return test


for _term in (
    'include', 'include:', 'exists', 'exists:', 'ip4', 'ip4:', 'ip6', 'ip6:', 'all:bad',
    'a:', 'mx:', 'ip4:999.1.1.1', 'ip4:192.0.2.1/33', 'ip6:::1/129', 'unknown', '+', '-', '~', '?',
):
    add_test(TestGeneratedSpfMatrices, 'test_invalid_mechanism_' + str(stable_id(_term) % 100000), _invalid_mechanism(_term))


def _broad_cidr(term):
    def test(self):
        report = audit_spf_record('v=spf1 ' + term + ' -all')
        self.assertIn(SPF_BROAD_CIDR, codes(report))
    return test


for _term in ('a/0', 'a/1', 'a/8', 'mx/8', 'a/24//8', 'mx:example.com//0', 'ip4:10.0.0.0/0', 'ip4:10.0.0.0/8', 'ip6:2001:db8::/8'):
    add_test(TestGeneratedSpfMatrices, 'test_broad_cidr_' + str(stable_id(_term) % 100000), _broad_cidr(_term))


def _not_broad_cidr(term):
    def test(self):
        report = audit_spf_record('v=spf1 ' + term + ' -all')
        self.assertNotIn(SPF_BROAD_CIDR, codes(report))
    return test


for _term in ('a/9', 'a/32', 'mx/16', 'a/24//9', 'ip4:10.0.0.0/9', 'ip6:2001:db8::/9'):
    add_test(TestGeneratedSpfMatrices, 'test_not_broad_cidr_' + str(stable_id(_term) % 100000), _not_broad_cidr(_term))


def _invalid_ip(term):
    def test(self):
        report = audit_spf_record('v=spf1 ' + term + ' -all')
        self.assertIn(SPF_IP_INVALID, codes(report))
    return test


for _term in (
    'ip4:256.0.0.1', 'ip4:1.2.3', 'ip4:1.2.3.4.5', 'ip4:01.2.3.4', 'ip4:abc', 'ip4:192.0.2.1/',
    'ip4:192.0.2.1/x', 'ip4:192.0.2.1/33', 'ip6:::1/', 'ip6:::1/x', 'ip6:::1/129', 'ip6:2001:db8::zz',
):
    add_test(TestGeneratedSpfMatrices, 'test_invalid_ip_' + str(stable_id(_term) % 100000), _invalid_ip(_term))


if __name__ == '__main__':
    unittest.main()
