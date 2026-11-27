"""MIME boundary and attachment filename hardening tests."""

from __future__ import annotations

import unittest

from pymailcage import DEFAULT_POLICY, MailCageError, sanitize_content_disposition_filename, validate_mime_boundary
from pymailcage.errors import INVALID_UTF8, MIME_BOUNDARY_CHARACTER, MIME_BOUNDARY_INVALID, MIME_BOUNDARY_TOO_LONG, RESOURCE_LIMIT
from helpers import add_test, codes, stable_id


class TestMimeCore(unittest.TestCase):
    def test_simple_boundary_valid(self):
        report = validate_mime_boundary('abc123')
        self.assertTrue(report.safe)
        self.assertEqual(report.normalized, 'abc123')

    def test_rfc_shaped_boundary_valid(self):
        report = validate_mime_boundary('----abc123')
        self.assertTrue(report.safe)

    def test_empty_boundary_rejected(self):
        report = validate_mime_boundary('')
        self.assertIn(MIME_BOUNDARY_INVALID, codes(report))

    def test_boundary_length_boundary(self):
        self.assertTrue(validate_mime_boundary('a' * 70).safe)
        report = validate_mime_boundary('a' * 71)
        self.assertIn(MIME_BOUNDARY_TOO_LONG, codes(report))

    def test_boundary_custom_length(self):
        policy = DEFAULT_POLICY.replace(max_mime_boundary_length=3)
        report = validate_mime_boundary('abcd', policy=policy)
        self.assertIn(MIME_BOUNDARY_TOO_LONG, codes(report))

    def test_boundary_trailing_double_hyphen_rejected(self):
        for boundary in ('--', 'abc--', '----abc--'):
            report = validate_mime_boundary(boundary)
            self.assertIn(MIME_BOUNDARY_INVALID, codes(report))
            self.assertFalse(report.safe)

    def test_boundary_leading_hyphens_remain_valid(self):
        self.assertTrue(validate_mime_boundary('----abc123').safe)

    def test_boundary_malformed_bytes(self):
        report = validate_mime_boundary(b'abc\xff')
        self.assertIn(INVALID_UTF8, codes(report))

    def test_filename_basic_preserved(self):
        self.assertEqual(sanitize_content_disposition_filename('invoice.pdf'), 'invoice.pdf')

    def test_filename_spaces_preserved_safely(self):
        self.assertEqual(sanitize_content_disposition_filename('my invoice.pdf'), 'my invoice.pdf')

    def test_filename_posix_path_removed(self):
        self.assertEqual(sanitize_content_disposition_filename('../../etc/passwd'), 'passwd')

    def test_filename_windows_path_removed(self):
        self.assertEqual(sanitize_content_disposition_filename('..\\..\\evil.txt'), 'evil.txt')

    def test_filename_trailing_path_separator_becomes_default(self):
        self.assertEqual(sanitize_content_disposition_filename('../../'), 'file')

    def test_filename_quote_breakout_neutralized(self):
        value = sanitize_content_disposition_filename('x"; filename=evil.exe')
        self.assertNotIn('"', value)
        self.assertNotIn(';', value)
        self.assertNotIn('=', value)

    def test_filename_semicolon_breakout_neutralized(self):
        value = sanitize_content_disposition_filename('x; filename=evil.exe')
        self.assertNotIn(';', value)

    def test_filename_encoded_traversal_neutralized(self):
        value = sanitize_content_disposition_filename('%2e%2e%2fevil.txt')
        self.assertNotIn('%', value)
        self.assertNotIn('/', value)

    def test_filename_nonascii_replaced(self):
        value = sanitize_content_disposition_filename('invoiсe.pdf')
        self.assertTrue(all(ord(char) < 128 for char in value))

    def test_filename_unpaired_surrogate_neutralized(self):
        value = sanitize_content_disposition_filename('a' + chr(0xD800) + '.txt')
        self.assertTrue(all(ord(char) < 128 for char in value))

    def test_filename_malformed_bytes_raise_typed_error(self):
        with self.assertRaises(MailCageError) as caught:
            sanitize_content_disposition_filename(b'a\xff.txt')
        self.assertEqual(caught.exception.code, INVALID_UTF8)

    def test_filename_accepts_valid_bytes(self):
        self.assertEqual(sanitize_content_disposition_filename(b'a.txt'), 'a.txt')

    def test_filename_max_bytes(self):
        policy = DEFAULT_POLICY.replace(max_filename_bytes=8)
        value = sanitize_content_disposition_filename('verylongname.txt', policy=policy)
        self.assertLessEqual(len(value), 8)
        self.assertTrue(value)

    def test_filename_zero_limit_typed_error(self):
        policy = DEFAULT_POLICY.replace(max_filename_bytes=0)
        with self.assertRaises(MailCageError) as caught:
            sanitize_content_disposition_filename('a.txt', policy=policy)
        self.assertEqual(caught.exception.code, RESOURCE_LIMIT)

    def test_filename_output_is_ascii_basename(self):
        for raw in ('../x.txt', 'a\\b.txt', 'x";y.txt', '..', '', 'a\x00b.txt'):
            value = sanitize_content_disposition_filename(raw)
            self.assertNotIn('/', value)
            self.assertNotIn('\\', value)
            self.assertTrue(all(ord(char) < 128 for char in value))
            self.assertTrue(value)


class TestGeneratedMimeMatrices(unittest.TestCase):
    pass


def _valid_boundary_char(char):
    def test(self):
        report = validate_mime_boundary('a' + char + 'z')
        self.assertTrue(report.safe, repr(char))
    return test


for _char in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'()+_,./:=?-":
    add_test(TestGeneratedMimeMatrices, 'test_boundary_valid_%02x' % ord(_char), _valid_boundary_char(_char))


def _invalid_boundary_char(char):
    def test(self):
        report = validate_mime_boundary('a' + char + 'z')
        self.assertFalse(report.safe)
        self.assertIn(MIME_BOUNDARY_CHARACTER, codes(report))
    return test


for _char in ' \t\r\n\x00\x7f";\\@[]<>*&#$%^!~`{}|é':
    add_test(TestGeneratedMimeMatrices, 'test_boundary_invalid_%04x' % ord(_char), _invalid_boundary_char(_char))


def _path_case(raw):
    def test(self):
        value = sanitize_content_disposition_filename(raw)
        self.assertNotIn('/', value)
        self.assertNotIn('\\', value)
        self.assertFalse(value.startswith('..'))
        self.assertTrue(value)
    return test


_paths = (
    '../evil.txt', '../../evil.txt', '../../../evil.txt', '..../evil.txt',
    '..\\evil.txt', '..\\..\\evil.txt', 'C:\\temp\\evil.txt', 'C:/temp/evil.txt',
    '/tmp/evil.txt', '//server/share/evil.txt', '\\\\server\\share\\evil.txt',
    'a/b/c/evil.txt', 'a\\b\\c\\evil.txt', './evil.txt', '.\\evil.txt',
    '....//evil.txt', '....\\\\evil.txt', '.././../evil.txt', '..%2fevil.txt',
    '..%5cevil.txt', '%2e%2e/evil.txt', '%2e%2e\\evil.txt', 'evil/..', 'evil\\..',
)
for _raw in _paths:
    add_test(TestGeneratedMimeMatrices, 'test_path_shape_' + str(stable_id(_raw) % 100000), _path_case(_raw))


def _reserved_case(name):
    def test(self):
        value = sanitize_content_disposition_filename(name)
        stem = value.split('.', 1)[0].upper()
        self.assertNotIn(stem, ('CON', 'PRN', 'AUX', 'NUL') + tuple('COM' + str(i) for i in range(1, 10)) + tuple('LPT' + str(i) for i in range(1, 10)))
    return test


for _name in ('CON', 'PRN', 'AUX', 'NUL', 'con.txt', 'PRN.exe', 'aux.pdf') + tuple('COM' + str(i) for i in range(1, 10)) + tuple('LPT' + str(i) + '.txt' for i in range(1, 10)):
    add_test(TestGeneratedMimeMatrices, 'test_reserved_' + _name.lower().replace('.', '_'), _reserved_case(_name))


def _executable_case(ext):
    def test(self):
        raw = 'invoice.pdf.' + ext
        value = sanitize_content_disposition_filename(raw)
        self.assertFalse(value.lower().endswith('.' + ext), value)
    return test


for _ext in ('exe', 'bat', 'cmd', 'com', 'msi', 'msp', 'mst', 'cpl', 'scr', 'ps1', 'psm1', 'psd1', 'vbs', 'vbe', 'js', 'jse', 'wsf', 'wsh', 'wsc', 'hta', 'lnk', 'url', 'dll', 'sys', 'drv', 'ocx', 'apk', 'ipa', 'jar', 'reg', 'inf', 'scf', 'iso', 'img', 'dmg', 'app', 'command', 'workflow'):
    add_test(TestGeneratedMimeMatrices, 'test_executable_extension_' + _ext, _executable_case(_ext))


def _unsafe_filename_char(char):
    def test(self):
        value = sanitize_content_disposition_filename('a' + char + 'b.txt')
        self.assertNotIn(char, value)
        self.assertTrue(all(ord(item) < 128 for item in value))
    return test


for _char in '\x00\x01\x07\x08\t\n\r\x0b\x0c\x7f\x80\x85\x9f':
    add_test(TestGeneratedMimeMatrices, 'test_filename_control_%02x' % ord(_char), _unsafe_filename_char(_char))


if __name__ == '__main__':
    unittest.main()
