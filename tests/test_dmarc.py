"""Offline DMARC policy parser tests."""

from __future__ import annotations

import unittest

from pymailcage import DEFAULT_POLICY, audit_dmarc_record
from pymailcage.errors import (
    DMARC_DUPLICATE_TAG,
    DMARC_PARTIAL_PERCENT,
    DMARC_PERCENT_INVALID,
    DMARC_POLICY_INVALID,
    DMARC_POLICY_MISSING,
    DMARC_POLICY_NONE,
    DMARC_RECORD_INVALID,
    DMARC_RUA_MISSING,
    DMARC_SUBPOLICY_WEAKER,
    DMARC_TAG_INVALID,
    DMARC_TAG_VALUE_INVALID,
    DMARC_UNKNOWN_TAG,
    DMARC_URI_INVALID,
    DMARC_VERSION_INVALID,
    INVALID_UTF8,
)
from helpers import add_test, codes, stable_id


class TestDmarcCore(unittest.TestCase):
    def assertHas(self, report, code):
        self.assertIn(code, codes(report))

    def test_full_reject_record_safe(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; rua=mailto:dmarc@example.com')
        self.assertTrue(report.safe)
        self.assertEqual(report.findings, ())
        self.assertEqual(report.stats['policy'], 'reject')

    def test_quarantine_with_all_tags_safe(self):
        record = 'v=DMARC1; p=quarantine; sp=quarantine; pct=100; adkim=s; aspf=s; rua=mailto:a@example.com; ruf=mailto:f@example.com; fo=1:d:s; rf=afrf; ri=86400'
        report = audit_dmarc_record(record)
        self.assertTrue(report.safe, [(x.code, x.message) for x in report.findings])

    def test_missing_version(self):
        report = audit_dmarc_record('p=reject; rua=mailto:a@example.com')
        self.assertHas(report, DMARC_VERSION_INVALID)

    def test_wrong_version(self):
        report = audit_dmarc_record('v=DMARC2; p=reject')
        self.assertHas(report, DMARC_VERSION_INVALID)

    def test_version_not_first(self):
        report = audit_dmarc_record('p=reject; v=DMARC1')
        self.assertHas(report, DMARC_VERSION_INVALID)

    def test_missing_policy(self):
        report = audit_dmarc_record('v=DMARC1; rua=mailto:a@example.com')
        self.assertHas(report, DMARC_POLICY_MISSING)

    def test_policy_none_is_unsafe(self):
        report = audit_dmarc_record('v=DMARC1; p=none; rua=mailto:a@example.com')
        self.assertHas(report, DMARC_POLICY_NONE)
        self.assertFalse(report.safe)

    def test_partial_pct_warning_and_strict_unsafe(self):
        record = 'v=DMARC1; p=reject; pct=50; rua=mailto:a@example.com'
        report = audit_dmarc_record(record)
        self.assertHas(report, DMARC_PARTIAL_PERCENT)
        self.assertTrue(report.safe)
        strict = audit_dmarc_record(record, policy=DEFAULT_POLICY.replace(strict=True))
        self.assertFalse(strict.safe)

    def test_missing_rua_warning(self):
        report = audit_dmarc_record('v=DMARC1; p=reject')
        self.assertHas(report, DMARC_RUA_MISSING)
        self.assertTrue(report.safe)

    def test_weaker_subdomain_policy_warning(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; sp=quarantine; rua=mailto:a@example.com')
        self.assertHas(report, DMARC_SUBPOLICY_WEAKER)

    def test_equal_subdomain_policy_no_weak_finding(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; sp=reject; rua=mailto:a@example.com')
        self.assertNotIn(DMARC_SUBPOLICY_WEAKER, codes(report))

    def test_unknown_tag_warning(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; x=1; rua=mailto:a@example.com')
        self.assertHas(report, DMARC_UNKNOWN_TAG)

    def test_duplicate_tag_error(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; p=quarantine; rua=mailto:a@example.com')
        self.assertHas(report, DMARC_DUPLICATE_TAG)

    def test_empty_inner_segment_error(self):
        report = audit_dmarc_record('v=DMARC1;; p=reject')
        self.assertHas(report, DMARC_TAG_INVALID)

    def test_trailing_semicolon_accepted(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; rua=mailto:a@example.com;')
        self.assertTrue(report.valid)

    def test_malformed_uri_rejected(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; rua=https://example.com')
        self.assertHas(report, DMARC_URI_INVALID)

    def test_multiple_report_uris(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; rua=mailto:a@example.com,mailto:b@example.com')
        self.assertTrue(report.valid)
        self.assertEqual(report.stats['rua_count'], 2)

    def test_uri_size_suffix(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; rua=mailto:a@example.com!50m')
        self.assertTrue(report.valid)

    def test_uri_percent_encoded_controls_rejected(self):
        for uri in ('mailto:a%0A@example.com', 'mailto:a%0D@example.com', 'mailto:a%00@example.com'):
            report = audit_dmarc_record('v=DMARC1; p=reject; rua=' + uri)
            self.assertHas(report, DMARC_URI_INVALID)
            self.assertFalse(report.valid)

    def test_uri_malformed_percent_and_raw_query_rejected(self):
        for uri in ('mailto:a%zz@example.com', 'mailto:a?x@example.com', 'mailto:a#x@example.com'):
            report = audit_dmarc_record('v=DMARC1; p=reject; rua=' + uri)
            self.assertHas(report, DMARC_URI_INVALID)

    def test_uri_valid_percent_encoded_ascii_accepted(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; rua=mailto:a%25@example.com')
        self.assertTrue(report.valid)

    def test_pct_zero_is_an_error(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; pct=0; rua=mailto:a@example.com')
        self.assertHas(report, DMARC_PARTIAL_PERCENT)
        self.assertFalse(report.valid)
        self.assertFalse(report.safe)

    def test_oversized_integer_tags_fail_closed_without_exception(self):
        policy = DEFAULT_POLICY.replace(max_record_length=10000)
        pct_record = 'v=DMARC1; p=reject; pct=' + '9' * 5000 + '; rua=mailto:a@example.com'
        ri_record = 'v=DMARC1; p=reject; ri=' + '9' * 5000 + '; rua=mailto:a@example.com'
        self.assertHas(audit_dmarc_record(pct_record, policy=policy), DMARC_PERCENT_INVALID)
        self.assertHas(audit_dmarc_record(ri_record, policy=policy), DMARC_TAG_VALUE_INVALID)

    def test_malformed_utf8(self):
        report = audit_dmarc_record(b'v=DMARC1; p=reject\xff')
        self.assertIn(INVALID_UTF8, codes(report))

    def test_nonascii_rejected(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; rua=mailto:a@exämple.com')
        self.assertHas(report, DMARC_RECORD_INVALID)

    def test_tag_limit(self):
        policy = DEFAULT_POLICY.replace(max_record_terms=3)
        report = audit_dmarc_record('v=DMARC1; p=reject; rua=mailto:a@example.com; pct=100', policy=policy)
        self.assertHas(report, DMARC_RECORD_INVALID)


class TestGeneratedDmarcMatrices(unittest.TestCase):
    pass


def _policy_case(value, valid=True):
    def test(self):
        report = audit_dmarc_record('v=DMARC1; p=' + value + '; rua=mailto:a@example.com')
        if valid:
            self.assertNotIn(DMARC_POLICY_INVALID, codes(report))
        else:
            self.assertIn(DMARC_POLICY_INVALID, codes(report))
    return test


for _value in ('reject', 'quarantine', 'none'):
    add_test(TestGeneratedDmarcMatrices, 'test_policy_valid_' + _value, _policy_case(_value, True))
for _value in ('block', '', '0'):
    add_test(TestGeneratedDmarcMatrices, 'test_policy_invalid_' + str(stable_id(_value) % 10000), _policy_case(_value, False))


def _pct_case(value, code=None):
    def test(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; pct=' + value + '; rua=mailto:a@example.com')
        if code is None:
            self.assertTrue(report.valid)
        else:
            self.assertIn(code, codes(report))
    return test


for _value in ('0', '1', '50', '99'):
    add_test(TestGeneratedDmarcMatrices, 'test_pct_partial_' + _value, _pct_case(_value, DMARC_PARTIAL_PERCENT))
for _value in ('100',):
    add_test(TestGeneratedDmarcMatrices, 'test_pct_full_' + _value, _pct_case(_value, None))
for _value in ('101', '-1', 'x', '1.5', '', '+1', '00100x'):
    add_test(TestGeneratedDmarcMatrices, 'test_pct_invalid_' + str(stable_id(_value) % 10000), _pct_case(_value, DMARC_PERCENT_INVALID))


def _alignment_case(tag, value, valid):
    def test(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; ' + tag + '=' + value + '; rua=mailto:a@example.com')
        if valid:
            self.assertTrue(report.valid)
        else:
            self.assertIn(DMARC_TAG_VALUE_INVALID, codes(report))
    return test


for _tag in ('adkim', 'aspf'):
    for _value in ('r', 's'):
        add_test(TestGeneratedDmarcMatrices, 'test_alignment_valid_' + _tag + '_' + _value, _alignment_case(_tag, _value, True))
    for _value in ('strict', 'x', '', 'rs'):
        add_test(TestGeneratedDmarcMatrices, 'test_alignment_invalid_' + _tag + '_' + str(stable_id(_value) % 1000), _alignment_case(_tag, _value, False))


def _uri_case(uri, valid):
    def test(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; rua=' + uri)
        if valid:
            self.assertTrue(report.valid, uri)
        else:
            self.assertIn(DMARC_URI_INVALID, codes(report))
    return test


for _uri in ('mailto:a@example.com', 'mailto:a+b@example.com', 'mailto:a@sub.example.com!10k', 'mailto:a@example.com!1g'):
    add_test(TestGeneratedDmarcMatrices, 'test_uri_valid_' + str(stable_id(_uri) % 100000), _uri_case(_uri, True))
for _uri in ('https://example.com', 'mailto:', 'mailto:a', 'mailto:a@@example.com', 'mailto:a@example.com!', 'mailto:a@example.com!x', 'ftp://x.example', 'mailto:a b@example.com'):
    add_test(TestGeneratedDmarcMatrices, 'test_uri_invalid_' + str(stable_id(_uri) % 100000), _uri_case(_uri, False))


def _fo_case(value, valid):
    def test(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; fo=' + value + '; rua=mailto:a@example.com')
        if valid:
            self.assertTrue(report.valid)
        else:
            self.assertIn(DMARC_TAG_VALUE_INVALID, codes(report))
    return test


for _value in ('0', '1', 'd', 's', '1:d:s', '0:1'):
    add_test(TestGeneratedDmarcMatrices, 'test_fo_valid_' + str(stable_id(_value) % 1000), _fo_case(_value, True))
for _value in ('', 'x', '1:1', '1::d', '01'):
    add_test(TestGeneratedDmarcMatrices, 'test_fo_invalid_' + str(stable_id(_value) % 1000), _fo_case(_value, False))


def _ri_case(value, valid):
    def test(self):
        report = audit_dmarc_record('v=DMARC1; p=reject; ri=' + value + '; rua=mailto:a@example.com')
        if valid:
            self.assertTrue(report.valid)
        else:
            self.assertIn(DMARC_TAG_VALUE_INVALID, codes(report))
    return test


for _value in ('1', '3600', '86400', '4294967295'):
    add_test(TestGeneratedDmarcMatrices, 'test_ri_valid_' + _value, _ri_case(_value, True))
for _value in ('0', '-1', 'x', '4294967296', ''):
    add_test(TestGeneratedDmarcMatrices, 'test_ri_invalid_' + str(stable_id(_value) % 1000), _ri_case(_value, False))


if __name__ == '__main__':
    unittest.main()
