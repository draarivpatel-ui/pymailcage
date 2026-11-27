"""Offline DKIM key record and DER key-strength tests."""

from __future__ import annotations

import base64
import unittest

from pymailcage import DEFAULT_POLICY, audit_dkim_record
from pymailcage.errors import (
    DKIM_DUPLICATE_TAG,
    DKIM_KEY_BASE64_INVALID,
    DKIM_KEY_MISSING,
    DKIM_KEY_PARSE_UNUSUAL,
    DKIM_KEY_REVOKED,
    DKIM_RECORD_INVALID,
    DKIM_TAG_INVALID,
    DKIM_TAG_VALUE_INVALID,
    DKIM_TEST_MODE,
    DKIM_UNKNOWN_TAG,
    DKIM_VERSION_INVALID,
    DKIM_VERSION_MISSING,
    DKIM_WEAK_HASH,
    DKIM_WEAK_RSA_KEY,
    INVALID_UTF8,
)
from helpers import add_test, codes, stable_id, der_integer, der_length, der_tlv, rsa_pkcs1_der, rsa_record


def ed25519_record():
    return 'v=DKIM1; k=ed25519; p=' + base64.b64encode(b'x' * 32).decode('ascii')


class TestDkimCore(unittest.TestCase):
    def assertHas(self, report, code):
        self.assertIn(code, codes(report))

    def test_rsa_2048_record_safe(self):
        report = audit_dkim_record(rsa_record(2048))
        self.assertTrue(report.safe)
        self.assertEqual(report.stats['key_bits'], 2048)
        self.assertEqual(report.stats['key_structure'], 'pkcs1')

    def test_rsa_1024_weak_error(self):
        report = audit_dkim_record(rsa_record(1024))
        self.assertHas(report, DKIM_WEAK_RSA_KEY)
        self.assertFalse(report.safe)

    def test_rsa_512_weak_critical(self):
        report = audit_dkim_record(rsa_record(512))
        self.assertHas(report, DKIM_WEAK_RSA_KEY)
        self.assertEqual(report.risk, 'critical')

    def test_rsa_2047_weak_boundary(self):
        report = audit_dkim_record(rsa_record(2047))
        self.assertHas(report, DKIM_WEAK_RSA_KEY)

    def test_rsa_2048_boundary_safe(self):
        self.assertTrue(audit_dkim_record(rsa_record(2048)).safe)

    def test_ed25519_raw_key_safe(self):
        report = audit_dkim_record(ed25519_record())
        self.assertTrue(report.safe)
        self.assertEqual(report.stats['key_bits'], 256)

    def test_missing_version_warning(self):
        record = rsa_record(2048, prefix='k=rsa; p=')
        report = audit_dkim_record(record)
        self.assertHas(report, DKIM_VERSION_MISSING)
        self.assertTrue(report.safe)

    def test_version_not_first_rejected(self):
        record = rsa_record(2048, prefix='k=rsa; v=DKIM1; p=')
        report = audit_dkim_record(record)
        self.assertHas(report, DKIM_VERSION_INVALID)

    def test_wrong_version_rejected(self):
        record = rsa_record(2048, prefix='v=DKIM2; k=rsa; p=')
        report = audit_dkim_record(record)
        self.assertHas(report, DKIM_VERSION_INVALID)

    def test_missing_key_error(self):
        report = audit_dkim_record('v=DKIM1; k=rsa')
        self.assertHas(report, DKIM_KEY_MISSING)

    def test_empty_key_revoked_warning(self):
        report = audit_dkim_record('v=DKIM1; k=rsa; p=')
        self.assertHas(report, DKIM_KEY_REVOKED)
        self.assertTrue(report.safe)
        strict = audit_dkim_record('v=DKIM1; k=rsa; p=', policy=DEFAULT_POLICY.replace(strict=True))
        self.assertFalse(strict.safe)

    def test_invalid_base64_error(self):
        report = audit_dkim_record('v=DKIM1; k=rsa; p=not!base64')
        self.assertHas(report, DKIM_KEY_BASE64_INVALID)

    def test_unpadded_base64_rejected(self):
        unpadded = audit_dkim_record('v=DKIM1; k=rsa; p=QUI')
        self.assertHas(unpadded, DKIM_KEY_BASE64_INVALID)

    def test_random_bytes_structure_unverified_error(self):
        value = base64.b64encode(b'not a der key').decode('ascii')
        report = audit_dkim_record('v=DKIM1; k=rsa; p=' + value)
        self.assertHas(report, DKIM_KEY_PARSE_UNUSUAL)
        self.assertFalse(report.safe)

    def test_duplicate_tag_error(self):
        report = audit_dkim_record('v=DKIM1; v=DKIM1; p=')
        self.assertHas(report, DKIM_DUPLICATE_TAG)

    def test_unknown_tag_warning(self):
        report = audit_dkim_record(rsa_record(2048) + '; x=1')
        self.assertHas(report, DKIM_UNKNOWN_TAG)

    def test_test_mode_warning(self):
        report = audit_dkim_record(rsa_record(2048) + '; t=y')
        self.assertHas(report, DKIM_TEST_MODE)

    def test_sha1_warning(self):
        report = audit_dkim_record(rsa_record(2048) + '; h=sha1')
        self.assertHas(report, DKIM_WEAK_HASH)

    def test_sha256_no_weak_warning(self):
        report = audit_dkim_record(rsa_record(2048) + '; h=sha256')
        self.assertNotIn(DKIM_WEAK_HASH, codes(report))

    def test_malformed_utf8(self):
        report = audit_dkim_record(b'v=DKIM1; p=\xff')
        self.assertIn(INVALID_UTF8, codes(report))

    def test_nonascii_rejected(self):
        report = audit_dkim_record(rsa_record(2048) + '; n=é')
        self.assertHas(report, DKIM_RECORD_INVALID)

    def test_tag_limit(self):
        policy = DEFAULT_POLICY.replace(max_record_terms=2)
        report = audit_dkim_record(rsa_record(2048), policy=policy)
        self.assertHas(report, DKIM_RECORD_INVALID)

    def test_key_with_spaces_accepted(self):
        encoded = base64.b64encode(rsa_pkcs1_der(2048)).decode('ascii')
        record = 'v=DKIM1; k=rsa; p=' + encoded[:40] + ' ' + encoded[40:]
        self.assertTrue(audit_dkim_record(record).valid)

    def test_spki_rsa_key_safe(self):
        rsa_oid = bytes.fromhex('2a864886f70d010101')
        alg = der_tlv(0x30, der_tlv(0x06, rsa_oid) + der_tlv(0x05, b''))
        key = rsa_pkcs1_der(2048)
        spki = der_tlv(0x30, alg + der_tlv(0x03, b'\x00' + key))
        report = audit_dkim_record('v=DKIM1; k=rsa; p=' + base64.b64encode(spki).decode('ascii'))
        self.assertTrue(report.safe)
        self.assertEqual(report.stats['key_structure'], 'spki')


class TestGeneratedDkimMatrices(unittest.TestCase):
    pass


def _bad_base64(value):
    def test(self):
        report = audit_dkim_record('v=DKIM1; k=rsa; p=' + value)
        self.assertIn(DKIM_KEY_BASE64_INVALID, codes(report))
    return test


for _value in ('', 'A', 'AA', 'AAA', '!!!!', 'AAAA*', 'AA=A', 'A===', '====', 'a b', 'QUJDRA'):
    if _value:
        add_test(TestGeneratedDkimMatrices, 'test_bad_base64_' + str(stable_id(_value) % 10000), _bad_base64(_value))


def _tag_value(tag, value, valid):
    def test(self):
        report = audit_dkim_record(rsa_record(2048) + '; ' + tag + '=' + value)
        if valid:
            self.assertTrue(report.valid, (tag, value, [x.code for x in report.findings]))
        else:
            self.assertIn(DKIM_TAG_VALUE_INVALID, codes(report))
    return test


for _value in ('sha256', 'sha1', 'sha1:sha256'):
    add_test(TestGeneratedDkimMatrices, 'test_h_valid_' + str(stable_id(_value) % 1000), _tag_value('h', _value, True))
for _value in ('md5', 'sha512', 'sha1:sha1', '', 'sha1:'):
    add_test(TestGeneratedDkimMatrices, 'test_h_invalid_' + str(stable_id(_value) % 1000), _tag_value('h', _value, False))
for _value in ('email', '*', 'email:*'):
    add_test(TestGeneratedDkimMatrices, 'test_s_valid_' + str(stable_id(_value) % 1000), _tag_value('s', _value, True))
for _value in ('web', 'email:email', '', 'email:'):
    add_test(TestGeneratedDkimMatrices, 'test_s_invalid_' + str(stable_id(_value) % 1000), _tag_value('s', _value, False))
for _value in ('y', 's', 'y:s'):
    add_test(TestGeneratedDkimMatrices, 'test_t_valid_' + str(stable_id(_value) % 1000), _tag_value('t', _value, True))
for _value in ('x', 'y:y', '', 'y:'):
    add_test(TestGeneratedDkimMatrices, 'test_t_invalid_' + str(stable_id(_value) % 1000), _tag_value('t', _value, False))
def _malformed_tag(segment):
    def test(self):
        report = audit_dkim_record(segment)
        self.assertIn(DKIM_TAG_INVALID, codes(report))
    return test


for _segment in ('v DKIM1; p=x', '=x; p=x', 'v=DKIM1;; p=x'):
    add_test(TestGeneratedDkimMatrices, 'test_malformed_tag_' + str(stable_id(_segment) % 1000), _malformed_tag(_segment))


def _der_junk(data):
    def test(self):
        encoded = base64.b64encode(data).decode('ascii')
        report = audit_dkim_record('v=DKIM1; k=rsa; p=' + encoded)
        self.assertIn(DKIM_KEY_PARSE_UNUSUAL, codes(report))
    return test


for _data in (b'', b'\x30', b'\x30\x00', b'\x02\x01\x03', b'\x30\x03\x02\x01\x03', b'\x31\x00', b'\x30\x82\x00', der_tlv(0x30, der_integer(3))):
    if _data:
        add_test(TestGeneratedDkimMatrices, 'test_der_junk_' + str(stable_id(_data) % 10000), _der_junk(_data))


if __name__ == '__main__':
    unittest.main()
