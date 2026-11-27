"""Header injection, SMTP smuggling, and RFC 2047 tests."""

from __future__ import annotations

import base64
import unittest
from collections.abc import Mapping

from pymailcage import (
    ENCODED_WORD_MALFORMED,
    ENCODED_WORD_UNSUPPORTED_CHARSET,
    ENCODED_WORD_UNSUPPORTED_ENCODING,
    MailCageError,
    audit_headers,
    encode_header_word,
    sanitize_header_value,
    validate_header_name,
)
from pymailcage.errors import (
    BARE_LINE_BREAK,
    BIDI_CONTROL,
    CONTROL_CHARACTER,
    CRLF_INJECTION,
    DUPLICATE_SECURITY_HEADER,
    ENCODED_WORD_TOO_LONG,
    ENCODED_WORD_UNSAFE_CONTENT,
    FOLDED_HEADER_INJECTION,
    HEADER_COUNT_EXCEEDED,
    HEADER_NAME_INVALID,
    HEADER_NAME_TOO_LONG,
    HEADER_VALUE_TOO_LONG,
    INVALID_UTF8,
    RESOURCE_LIMIT,
    SMTP_SMUGGLING,
    UNPAIRED_SURROGATE,
)
from pymailcage.headers import validate_encoded_word_token
from pymailcage import DEFAULT_POLICY
from helpers import add_test, codes


def has_code(report, code):
    return code in codes(report)


class TestHeaderValidationCore(unittest.TestCase):
    def assertHas(self, report, code):
        self.assertIn(code, codes(report))

    def test_simple_header_block_is_safe(self):
        report = audit_headers([("From", "Example <security@example.com>"), ("Subject", "Hello")])
        self.assertTrue(report.safe)
        self.assertTrue(report.valid)
        self.assertEqual(report.findings, ())
        self.assertEqual(report.stats["count"], 2)

    def test_raw_header_block_is_parsed(self):
        report = audit_headers("From: Example <security@example.com>\r\nSubject: Hello\r\n")
        self.assertTrue(report.safe)
        self.assertEqual(report.stats["count"], 2)

    def test_mapping_values_expand_duplicate_entries(self):
        report = audit_headers({"Subject": ["one", "two"], "X-Test": "ok"})
        self.assertTrue(has_code(report, DUPLICATE_SECURITY_HEADER))
        self.assertFalse(report.safe)

    def test_header_report_is_tuple_backed(self):
        report = audit_headers([("Subject", "hello")])
        self.assertIsInstance(report.findings, tuple)
        with self.assertRaises(AttributeError):
            report.safe = False

    def test_validate_header_name_normalizes_ascii_case(self):
        report = validate_header_name("X-Custom-Header")
        self.assertTrue(report.safe)
        self.assertEqual(report.normalized, "x-custom-header")

    def test_validate_header_name_empty(self):
        report = validate_header_name("")
        self.assertFalse(report.safe)
        self.assertHas(report, HEADER_NAME_INVALID)

    def test_validate_header_name_bytes_valid(self):
        report = validate_header_name(b"Subject")
        self.assertTrue(report.safe)
        self.assertEqual(report.normalized, "subject")

    def test_validate_header_name_invalid_bytes_are_typed_finding(self):
        report = validate_header_name(b"X\xff")
        self.assertFalse(report.safe)
        self.assertIn(INVALID_UTF8, codes(report))

    def test_sanitize_header_value_removes_line_breaks(self):
        value = sanitize_header_value("hello\r\n Bcc: evil@example.com")
        self.assertNotIn("\r", value)
        self.assertNotIn("\n", value)
        self.assertNotIn("Bcc:", value.split(" ", 1)[0])

    def test_sanitize_header_value_replaces_controls_with_spaces(self):
        value = sanitize_header_value("a\x00b\x7fc\x85d")
        self.assertNotIn("\x00", value)
        self.assertNotIn("\x7f", value)
        self.assertNotIn("\x85", value)

    def test_sanitize_header_value_removes_bidi_controls(self):
        value = sanitize_header_value("ab" + chr(0x202E) + "cd")
        self.assertEqual(value, "abcd")

    def test_sanitize_header_value_removes_unpaired_surrogates(self):
        value = sanitize_header_value("ab" + chr(0xD800) + "cd")
        self.assertEqual(value, "abcd")

    def test_sanitize_header_value_replaces_bad_encoded_word(self):
        value = sanitize_header_value("x =?UTF-8?B?not-base64?= y")
        self.assertIn("[encoded-word-removed]", value)
        self.assertNotIn("not-base64", value)

    def test_sanitize_header_value_preserves_safe_encoded_word(self):
        token = "=?UTF-8?B?" + base64.b64encode("héllo".encode("utf-8")).decode("ascii") + "?="
        self.assertEqual(sanitize_header_value("x " + token), "x " + token)

    def test_sanitize_header_value_accepts_utf8_bytes(self):
        self.assertEqual(sanitize_header_value("héllo".encode("utf-8")), "héllo")

    def test_sanitize_header_value_rejects_malformed_bytes_with_typed_error(self):
        with self.assertRaises(MailCageError) as caught:
            sanitize_header_value(b"abc\xff")
        self.assertEqual(caught.exception.code, INVALID_UTF8)

    def test_sanitize_header_value_rejects_non_text_with_typed_error(self):
        with self.assertRaises(MailCageError):
            sanitize_header_value(object())

    def test_encode_header_word_round_trip_unicode(self):
        token = encode_header_word("héllo")
        self.assertTrue(token.startswith("=?UTF-8?B?"))
        result = validate_encoded_word_token(token)
        self.assertTrue(result.ok)
        self.assertEqual(result.decoded, "héllo")

    def test_encode_header_word_round_trip_ascii(self):
        token = encode_header_word("hello")
        result = validate_encoded_word_token(token)
        self.assertTrue(result.ok)
        self.assertEqual(result.decoded, "hello")

    def test_encode_header_word_rejects_control_input(self):
        with self.assertRaises(MailCageError) as caught:
            encode_header_word("bad\ninput")
        self.assertEqual(caught.exception.code, CONTROL_CHARACTER)

    def test_encode_header_word_rejects_bidi_input(self):
        with self.assertRaises(MailCageError) as caught:
            encode_header_word("bad" + chr(0x202E))
        self.assertEqual(caught.exception.code, BIDI_CONTROL)

    def test_encode_header_word_rejects_unpaired_surrogate(self):
        with self.assertRaises(MailCageError) as caught:
            encode_header_word("bad" + chr(0xD800))
        self.assertEqual(caught.exception.code, UNPAIRED_SURROGATE)

    def test_encode_header_word_rejects_overlong_output(self):
        with self.assertRaises(MailCageError) as caught:
            encode_header_word("x" * 60)
        self.assertEqual(caught.exception.code, ENCODED_WORD_TOO_LONG)

    def test_encode_header_word_rejects_malformed_bytes_with_typed_error(self):
        with self.assertRaises(MailCageError) as caught:
            encode_header_word(b"\xff")
        self.assertEqual(caught.exception.code, INVALID_UTF8)

    def test_valid_q_encoded_word_is_accepted(self):
        result = validate_encoded_word_token("=?UTF-8?Q?hello_world?=")
        self.assertTrue(result.ok)
        self.assertEqual(result.decoded, "hello world")

    def test_unclosed_encoded_word_is_reported(self):
        report = audit_headers([("Subject", "hello =?UTF-8?B?abc")])
        self.assertFalse(report.safe)
        self.assertHas(report, ENCODED_WORD_MALFORMED)

    def test_encoded_word_with_control_payload_is_reported(self):
        payload = base64.b64encode(b"bad\x00text").decode("ascii")
        report = audit_headers([("Subject", "=?UTF-8?B?" + payload + "?=")])
        self.assertFalse(report.safe)
        self.assertHas(report, ENCODED_WORD_UNSAFE_CONTENT)

    def test_encoded_word_with_hidden_bcc_is_reported(self):
        payload = base64.b64encode(b"Bcc: evil@example.com").decode("ascii")
        token = "=?UTF-8?B?" + payload + "?="
        report = audit_headers([("Subject", token)])
        self.assertFalse(report.safe)
        self.assertHas(report, ENCODED_WORD_UNSAFE_CONTENT)
        self.assertNotIn(token, sanitize_header_value(token))

    def test_split_encoded_words_forming_bcc_are_reported(self):
        def word(text):
            return "=?UTF-8?B?" + base64.b64encode(text.encode("utf-8")).decode("ascii") + "?="
        value = word("B") + " " + word("cc") + ": evil@example.com"
        report = audit_headers([("Subject", value)])
        self.assertFalse(report.safe)
        self.assertHas(report, ENCODED_WORD_UNSAFE_CONTENT)
        cleaned = sanitize_header_value(value)
        self.assertNotIn("=?UTF-8?B?", cleaned)

    def test_recipient_header_duplicates_are_security_sensitive(self):
        for name in ("To", "Cc", "Bcc", "Content-Transfer-Encoding"):
            report = audit_headers([(name, "one"), (name.lower(), "two")])
            self.assertHas(report, DUPLICATE_SECURITY_HEADER)

    def test_noncanonical_base64_encoded_word_is_reported(self):
        report = audit_headers([("Subject", "=?UTF-8?B?/x==?=")])
        self.assertFalse(report.safe)
        self.assertHas(report, ENCODED_WORD_MALFORMED)

    def test_unsupported_charset_has_specific_code(self):
        report = audit_headers([("Subject", "=?UTF-16?B?AAAA?=")])
        self.assertHas(report, ENCODED_WORD_UNSUPPORTED_CHARSET)

    def test_unsupported_encoding_has_specific_code(self):
        report = audit_headers([("Subject", "=?UTF-8?X?AAAA?=")])
        self.assertHas(report, ENCODED_WORD_UNSUPPORTED_ENCODING)

    def test_folded_header_injection_has_specific_code(self):
        report = audit_headers([("Subject", "x\r\n Bcc: evil@example.com")])
        self.assertHas(report, FOLDED_HEADER_INJECTION)
        self.assertHas(report, CRLF_INJECTION)
        self.assertFalse(report.safe)

    def test_bare_lf_has_specific_code(self):
        report = audit_headers([("Subject", "x\ny")])
        self.assertHas(report, BARE_LINE_BREAK)

    def test_bare_cr_has_specific_code(self):
        report = audit_headers([("Subject", "x\ry")])
        self.assertHas(report, BARE_LINE_BREAK)

    def test_crlf_pair_is_not_bare_break(self):
        report = audit_headers([("Subject", "x\r\ny")])
        self.assertNotIn(BARE_LINE_BREAK, codes(report))
        self.assertHas(report, CRLF_INJECTION)

    def test_dot_break_smuggling_is_critical(self):
        report = audit_headers([("Subject", "x\n.\nMAIL FROM:<evil@example.com>")])
        self.assertHas(report, SMTP_SMUGGLING)
        self.assertIn("critical", tuple(item.severity for item in report.findings if item.code == SMTP_SMUGGLING))

    def test_duplicate_from_case_insensitive(self):
        report = audit_headers([("From", "a@example.com"), ("fRoM", "b@example.com")])
        self.assertHas(report, DUPLICATE_SECURITY_HEADER)

    def test_duplicate_nonsensitive_header_is_allowed(self):
        report = audit_headers([("X-Test", "a"), ("x-test", "b")])
        self.assertTrue(report.safe)

    def test_long_header_value_is_bounded(self):
        policy = DEFAULT_POLICY.replace(max_header_value_bytes=8)
        report = audit_headers([("Subject", "x" * 20)], policy=policy)
        self.assertHas(report, HEADER_VALUE_TOO_LONG)

    def test_long_header_name_is_bounded(self):
        policy = DEFAULT_POLICY.replace(max_header_name_length=4)
        report = audit_headers([("X-Long", "x")], policy=policy)
        self.assertHas(report, HEADER_NAME_TOO_LONG)

    def test_header_count_is_bounded(self):
        policy = DEFAULT_POLICY.replace(max_header_count=2)
        report = audit_headers([("X-A", "1"), ("X-B", "2"), ("X-C", "3")], policy=policy)
        self.assertHas(report, HEADER_COUNT_EXCEEDED)

    def test_lazy_mapping_iteration_stops_at_header_limit(self):
        class LazyHeaders(Mapping):
            def __init__(self):
                self.pulled = 0

            def __iter__(self):
                for index in range(1000):
                    self.pulled += 1
                    yield "X-" + str(index)

            def __len__(self):
                return 1000

            def __getitem__(self, key):
                return "value"

        headers = LazyHeaders()
        policy = DEFAULT_POLICY.replace(max_header_count=2)
        report = audit_headers(headers, policy=policy)
        self.assertHas(report, HEADER_COUNT_EXCEEDED)
        self.assertLessEqual(headers.pulled, 3)

    def test_max_findings_is_bounded(self):
        policy = DEFAULT_POLICY.replace(max_findings=3)
        entries = [("X-H" + str(index), "bad\n" + str(index)) for index in range(10)]
        report = audit_headers(entries, policy=policy)
        self.assertLessEqual(len(report.findings), 3)
        self.assertHas(report, RESOURCE_LIMIT)

    def test_invalid_utf8_header_value_is_typed_finding(self):
        report = audit_headers([(b"Subject", b"bad\xff")])
        self.assertFalse(report.safe)
        self.assertIn(INVALID_UTF8, codes(report))

    def test_malformed_pair_shape_is_reported(self):
        report = audit_headers([("Subject", "ok"), ("broken",)])
        self.assertFalse(report.safe)

    def test_non_mapping_non_iterable_input_is_reported(self):
        report = audit_headers(12345)
        self.assertFalse(report.safe)

    def test_starttls_smuggling_shape_rejected(self):
        report = audit_headers([('Subject', 'x\nSTARTTLS')])
        self.assertHas(report, SMTP_SMUGGLING)

    def test_auth_smuggling_shape_rejected(self):
        report = audit_headers([('Subject', 'x\nAUTH LOGIN')])
        self.assertHas(report, SMTP_SMUGGLING)


class TestGeneratedHeaderMatrices(unittest.TestCase):
    pass


def _control_case(char):
    def test(self):
        report = audit_headers([("Subject", "a" + char + "b")])
        self.assertIn(CONTROL_CHARACTER, codes(report))
        self.assertFalse(report.safe)
    return test


for _codepoint in list(range(0x00, 0x20)) + [0x7F] + list(range(0x80, 0xA0)):
    add_test(TestGeneratedHeaderMatrices, "test_control_%04x_rejected" % _codepoint, _control_case(chr(_codepoint)))


def _format_case(char):
    def test(self):
        report = audit_headers([("Subject", "a" + char + "b")])
        self.assertIn(BIDI_CONTROL, codes(report))
        self.assertFalse(report.safe)
    return test


_format_codepoints = [0x00AD]
_format_codepoints += list(range(0x200B, 0x2010))
_format_codepoints += list(range(0x202A, 0x202F))
_format_codepoints += list(range(0x2060, 0x2065))
_format_codepoints += list(range(0x2066, 0x206A))
_format_codepoints += [0xFEFF]
_format_codepoints += list(range(0x1BCA0, 0x1BCA4))
_format_codepoints += list(range(0x1D173, 0x1D17B))
_format_codepoints += [0xE0001, 0xE0020, 0xE007F]
for _codepoint in _format_codepoints:
    add_test(TestGeneratedHeaderMatrices, "test_format_%06x_rejected" % _codepoint, _format_case(chr(_codepoint)))


def _valid_name_char(char):
    def test(self):
        report = validate_header_name("X" + char + "Z")
        self.assertTrue(report.safe, char)
    return test


for _char in "!#$%&'*+.^_`|~-" + "09azAZ":
    add_test(TestGeneratedHeaderMatrices, "test_header_name_valid_%02x" % ord(_char), _valid_name_char(_char))


def _invalid_name_char(char):
    def test(self):
        report = validate_header_name("X" + char + "Z")
        self.assertFalse(report.safe)
        self.assertIn(HEADER_NAME_INVALID, codes(report))
    return test


for _char in "()<>@,;:\\\"/[]?= \t\r\n\x00":
    add_test(TestGeneratedHeaderMatrices, "test_header_name_invalid_%02x" % ord(_char), _invalid_name_char(_char))


def _smtp_case(command):
    def test(self):
        report = audit_headers([("Subject", "x\n" + command)])
        self.assertIn(SMTP_SMUGGLING, codes(report))
        self.assertFalse(report.safe)
    return test


for _command in (
    "MAIL FROM:<evil@example.com>",
    "RCPT TO:<victim@example.com>",
    "DATA",
    "RSET",
    "EHLO evil.example",
    "HELO evil.example",
    "QUIT",
    "VRFY user",
    "EXPN list",
    "NOOP",
):
    add_test(TestGeneratedHeaderMatrices, "test_smtp_smuggling_" + _command.split(" ", 1)[0].lower(), _smtp_case(_command))


def _duplicate_case(name):
    def test(self):
        report = audit_headers([(name, "one"), (name.lower(), "two")])
        self.assertIn(DUPLICATE_SECURITY_HEADER, codes(report))
    return test


for _name in ("From", "Sender", "Reply-To", "Return-Path", "Subject", "Message-ID", "Date", "MIME-Version", "Content-Type"):
    add_test(TestGeneratedHeaderMatrices, "test_duplicate_sensitive_" + _name.lower().replace("-", "_"), _duplicate_case(_name))


if __name__ == "__main__":
    unittest.main()
