"""Immutable policy, typed error, Unicode, and resource-bound tests."""

from __future__ import annotations

import unittest

from pymailcage import (
    DEFAULT_POLICY,
    ERROR_CODES,
    MailCageError,
    MailPolicy,
    audit_dkim_record,
    audit_dmarc_record,
    audit_headers,
    audit_spf_record,
    encode_header_word,
    sanitize_content_disposition_filename,
    sanitize_header_value,
    validate_email_address,
    validate_header_name,
    validate_mime_boundary,
)
from pymailcage.errors import HEADER_NAME_TOO_LONG, INVALID_INPUT, INVALID_OPTIONS, INVALID_UTF8, RESOURCE_LIMIT, UNPAIRED_SURROGATE
from pymailcage.policy import normalize_policy
from pymailcage.types import limited_findings, make_finding
from helpers import add_test, codes, rsa_record


class TestPolicyImmutability(unittest.TestCase):
    def test_default_policy_is_mailpolicy(self):
        self.assertIsInstance(DEFAULT_POLICY, MailPolicy)

    def test_normal_assignment_rejected(self):
        with self.assertRaises(AttributeError):
            DEFAULT_POLICY.strict = True

    def test_object_setattr_rejected(self):
        with self.assertRaises(AttributeError):
            object.__setattr__(DEFAULT_POLICY, 'strict', True)

    def test_tuple_item_assignment_rejected(self):
        with self.assertRaises(TypeError):
            DEFAULT_POLICY[0] = True

    def test_delete_attribute_rejected(self):
        with self.assertRaises(AttributeError):
            del DEFAULT_POLICY.strict

    def test_replace_returns_independent_policy(self):
        changed = DEFAULT_POLICY.replace(strict=True, max_findings=5)
        self.assertTrue(changed.strict)
        self.assertEqual(changed.max_findings, 5)
        self.assertFalse(DEFAULT_POLICY.strict)
        self.assertEqual(DEFAULT_POLICY.max_findings, 256)

    def test_mapping_policy_converted_to_immutable_policy(self):
        policy = normalize_policy({'strict': True})
        self.assertIsInstance(policy, MailPolicy)
        self.assertTrue(policy.strict)

    def test_policy_as_dict_is_copy(self):
        values = DEFAULT_POLICY.as_dict()
        values['strict'] = True
        self.assertFalse(DEFAULT_POLICY.strict)

    def test_error_codes_have_required_prefix(self):
        for value in ERROR_CODES.values():
            self.assertTrue(value.startswith('PYMAILCAGE_'))

    def test_error_details_do_not_embed_input_in_string(self):
        try:
            encode_header_word('bad\ninput')
        except MailCageError as exc:
            self.assertNotIn('bad\ninput', str(exc))
            self.assertTrue(str(exc).startswith('PYMAILCAGE_'))
        else:
            self.fail('expected MailCageError')


class TestGeneratedPolicyMatrix(unittest.TestCase):
    pass


def _bad_bool(field):
    def test(self):
        with self.assertRaises(MailCageError) as caught:
            MailPolicy(**{field: 1})
        self.assertEqual(caught.exception.code, INVALID_OPTIONS)
    return test


for _field in ('strict', 'require_angle_brackets', 'allow_display_name', 'allow_unicode_domain', 'allow_punycode', 'reject_mixed_script', 'reject_confusable_script', 'reject_display_name_spoofing'):
    add_test(TestGeneratedPolicyMatrix, 'test_bool_policy_' + _field, _bad_bool(_field))


def _bad_int(field, value):
    def test(self):
        with self.assertRaises(MailCageError) as caught:
            MailPolicy(**{field: value})
        self.assertEqual(caught.exception.code, INVALID_OPTIONS)
    return test


for _field in ('max_findings', 'max_input_bytes', 'max_header_count', 'max_header_name_length', 'max_header_value_bytes', 'max_total_header_bytes', 'max_address_input_bytes', 'max_display_name_bytes', 'max_mime_boundary_length', 'max_filename_bytes', 'spf_max_lookups', 'max_record_length', 'max_record_terms', 'max_encoded_word_length'):
    for _value, _label in ((-1, 'negative'), (1.5, 'float'), (True, 'bool'), ('1', 'str')):
        add_test(TestGeneratedPolicyMatrix, 'test_int_policy_%s_%s' % (_field, _label), _bad_int(_field, _value))


def _unknown_policy(name):
    def test(self):
        with self.assertRaises(MailCageError) as caught:
            MailPolicy(**{name: 1})
        self.assertEqual(caught.exception.code, INVALID_OPTIONS)
    return test


for _name in ('unknown', 'strictness', 'maxFinding', 'max_findings_extra'):
    add_test(TestGeneratedPolicyMatrix, 'test_unknown_policy_' + _name, _unknown_policy(_name))


class TestResourceAndUnicodeBoundaries(unittest.TestCase):
    def test_report_findings_tuple_and_mapping_readonly(self):
        report = audit_headers([('Subject', 'bad\n')])
        self.assertIsInstance(report.findings, tuple)
        with self.assertRaises(TypeError):
            report.findings[0].details['x'] = 1
        with self.assertRaises(TypeError):
            report.stats['x'] = 1

    def test_max_findings_one_still_reports_resource_limit(self):
        policy = DEFAULT_POLICY.replace(max_findings=1)
        report = audit_headers([('Subject', 'x\n'), ('X-A', 'y\n')], policy=policy)
        self.assertEqual(len(report.findings), 1)
        self.assertIn(RESOURCE_LIMIT, codes(report))

    def test_header_total_bytes_limit(self):
        policy = DEFAULT_POLICY.replace(max_total_header_bytes=10, max_header_value_bytes=100, max_input_bytes=100)
        report = audit_headers([('X-Long', '12345678901')], policy=policy)
        self.assertFalse(report.safe)

    def test_record_byte_limit_across_linters(self):
        policy = DEFAULT_POLICY.replace(max_record_length=4)
        self.assertFalse(audit_spf_record('v=spf1 -all', policy=policy).safe)
        self.assertFalse(audit_dmarc_record('v=DMARC1; p=reject', policy=policy).safe)
        self.assertFalse(audit_dkim_record(rsa_record(2048), policy=policy).safe)

    def test_spf_lookup_limit_configurable(self):
        policy = DEFAULT_POLICY.replace(spf_max_lookups=1)
        report = audit_spf_record('v=spf1 include:a.example include:b.example -all', policy=policy)
        self.assertFalse(report.safe)

    def test_header_value_sanitizer_truncates(self):
        policy = DEFAULT_POLICY.replace(max_header_value_bytes=5)
        self.assertEqual(sanitize_header_value('abcdefghij', policy=policy), 'abcde')

    def test_filename_sanitizer_truncates_after_neutralization(self):
        policy = DEFAULT_POLICY.replace(max_filename_bytes=6)
        self.assertLessEqual(len(sanitize_content_disposition_filename('invoice.pdf.exe', policy=policy)), 6)

    def test_validate_header_name_limit(self):
        policy = DEFAULT_POLICY.replace(max_header_name_length=2)
        self.assertFalse(validate_header_name('abc', policy=policy).safe)

    def test_validate_boundary_limit(self):
        policy = DEFAULT_POLICY.replace(max_mime_boundary_length=2)
        self.assertFalse(validate_mime_boundary('abc', policy=policy).safe)

    def test_unpaired_surrogate_header_sanitize_does_not_raise_unicode_error(self):
        value = sanitize_header_value('a' + chr(0xD800) + 'b')
        self.assertEqual(value, 'ab')

    def test_unpaired_surrogate_encode_raises_typed_error(self):
        with self.assertRaises(MailCageError) as caught:
            encode_header_word(chr(0xDC00))
        self.assertEqual(caught.exception.code, UNPAIRED_SURROGATE)

    def test_unpaired_surrogate_filename_does_not_raise_unicode_error(self):
        value = sanitize_content_disposition_filename('a' + chr(0xD800) + '.txt')
        self.assertTrue(value)

    def test_released_memoryview_is_typed_invalid_input_not_value_error(self):
        auditors = (
            audit_headers,
            validate_email_address,
            validate_header_name,
            validate_mime_boundary,
            audit_spf_record,
            audit_dmarc_record,
            audit_dkim_record,
        )
        for auditor in auditors:
            released = memoryview(b'x')
            released.release()
            report = auditor(released)
            self.assertIn(INVALID_INPUT, codes(report), auditor.__name__)

    def test_released_memoryview_throwing_api_is_typed_error(self):
        released = memoryview(b'x')
        released.release()
        with self.assertRaises(MailCageError) as caught:
            sanitize_header_value(released)
        self.assertEqual(caught.exception.code, INVALID_INPUT)

    def test_zero_finding_limit_still_fails_closed(self):
        original = (make_finding(INVALID_INPUT, 'error', 'original error'),)
        bounded = limited_findings(original, 0)
        self.assertEqual(len(bounded), 1)
        self.assertEqual(bounded[0].code, RESOURCE_LIMIT)
        self.assertEqual(bounded[0].severity, 'error')

    def test_max_input_bytes_is_not_weakened_by_field_limits(self):
        policy = DEFAULT_POLICY.replace(max_input_bytes=10, max_header_value_bytes=100, max_header_name_length=100, max_mime_boundary_length=60)
        self.assertFalse(audit_headers([('X-Test', 'a' * 50)], policy=policy).safe)
        self.assertFalse(validate_header_name('a' * 50, policy=policy).safe)
        self.assertFalse(validate_mime_boundary('a' * 50, policy=policy).safe)

    def test_max_input_bytes_bounds_filename_before_output_limit(self):
        policy = DEFAULT_POLICY.replace(max_input_bytes=5, max_filename_bytes=20)
        self.assertEqual(sanitize_content_disposition_filename('abcdefghij.txt', policy=policy), 'abcde')

    def test_wide_memoryview_counts_bytes_not_elements(self):
        import array
        value = memoryview(array.array('H', [0x4141] * 3000))
        policy = DEFAULT_POLICY.replace(max_input_bytes=4096, max_header_name_length=10000)
        report = validate_header_name(value, policy=policy)
        self.assertFalse(report.safe)
        self.assertIn(HEADER_NAME_TOO_LONG, codes(report))

    def test_strided_memoryview_is_rejected_fail_closed(self):
        value = memoryview(bytearray(b'a' * 100))[::2]
        report = validate_header_name(value)
        self.assertIn(INVALID_INPUT, codes(report))
        self.assertFalse(report.safe)


class TestGeneratedMalformedBytes(unittest.TestCase):
    pass


def _malformed_api_case(kind):
    def test(self):
        if kind == 'headers':
            report = audit_headers(b'Subject: bad\xff')
        elif kind == 'address':
            report = validate_email_address(b'a\xff@example.com')
        elif kind == 'mime':
            report = validate_mime_boundary(b'a\xff')
        elif kind == 'spf':
            report = audit_spf_record(b'v=spf1 \xff-all')
        elif kind == 'dmarc':
            report = audit_dmarc_record(b'v=DMARC1; p=\xff')
        else:
            report = audit_dkim_record(b'v=DKIM1; p=\xff')
        self.assertIn(INVALID_UTF8, codes(report))
    return test


for _kind in ('headers', 'address', 'mime', 'spf', 'dmarc', 'dkim'):
    add_test(TestGeneratedMalformedBytes, 'test_malformed_bytes_' + _kind, _malformed_api_case(_kind))


if __name__ == '__main__':
    unittest.main()
