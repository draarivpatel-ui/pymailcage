"""Strict address, display-name, punycode, and homograph tests."""

from __future__ import annotations

import unittest

from pymailcage import DEFAULT_POLICY, MailCageError, inspect_email_address, normalize_email_address, parse_email_address, validate_email_address
from pymailcage.errors import (
    ADDRESS_INPUT_TOO_LONG,
    ADDRESS_SYNTAX,
    ADDRESS_TOO_LONG,
    BIDI_CONTROL,
    COMMENT_FORBIDDEN,
    CONFUSABLE_SCRIPT_DOMAIN,
    CONTROL_CHARACTER,
    DISPLAY_NAME_CONTAINS_ADDRESS,
    DISPLAY_NAME_INVALID,
    DISPLAY_NAME_SPOOFING,
    DOMAIN_DOT_SYNTAX,
    DOMAIN_LABEL_SYNTAX,
    DOMAIN_LABEL_TOO_LONG,
    EMPTY_DOMAIN,
    EMPTY_LOCAL_PART,
    INTERNATIONALIZED_DOMAIN,
    INTERNATIONALIZED_LOCAL_PART,
    INVALID_UTF8,
    IP_LITERAL_DOMAIN,
    LOCAL_PART_DOT_SYNTAX,
    LOCAL_PART_SYNTAX,
    LOCAL_PART_TOO_LONG,
    MIXED_SCRIPT_DOMAIN,
    MULTIPLE_ANGLE_ADDRESSES,
    NUMERIC_IP_DOMAIN,
    PUNYCODE_DOMAIN,
    QUOTED_LOCAL_PART,
    SOURCE_ROUTE_FORBIDDEN,
    UNPAIRED_SURROGATE,
)
from helpers import add_test, codes, stable_id


class TestAddressCore(unittest.TestCase):
    def assertHas(self, report, code):
        self.assertIn(code, codes(report))

    def test_plain_address_parses(self):
        parsed = parse_email_address("user@example.com")
        self.assertEqual(parsed.local_part, "user")
        self.assertEqual(parsed.domain, "example.com")
        self.assertEqual(parsed.normalized, "user@example.com")
        self.assertFalse(parsed.homograph)

    def test_domain_is_lowercase_normalized(self):
        self.assertEqual(normalize_email_address("User@EXAMPLE.COM"), "User@example.com")

    def test_validate_returns_non_throwing_report(self):
        report = validate_email_address("bad input")
        self.assertFalse(report.safe)
        self.assertFalse(report.valid)
        self.assertIsInstance(report.findings, tuple)

    def test_parse_raises_typed_error_not_value_error(self):
        with self.assertRaises(MailCageError) as caught:
            parse_email_address("bad input")
        self.assertTrue(caught.exception.code.startswith("PYMAILCAGE_"))
        self.assertNotIsInstance(caught.exception, ValueError)

    def test_display_name_same_address_is_informational(self):
        report = validate_email_address('"user@example.com" <user@example.com>')
        self.assertTrue(report.valid)
        self.assertHas(report, DISPLAY_NAME_CONTAINS_ADDRESS)

    def test_display_name_different_address_is_spoofing(self):
        report = validate_email_address('"admin@bank.com" <attacker@evil.test>')
        self.assertFalse(report.safe)
        self.assertHas(report, DISPLAY_NAME_SPOOFING)

    def test_parse_display_spoof_raises(self):
        with self.assertRaises(MailCageError) as caught:
            parse_email_address('"admin@bank.com" <attacker@evil.test>')
        self.assertEqual(caught.exception.code, DISPLAY_NAME_SPOOFING)

    def test_display_name_normal_angle_form(self):
        parsed = parse_email_address('Example User <user@example.com>')
        self.assertEqual(parsed.display_name, "Example User")
        self.assertTrue(parsed.angle_brackets)

    def test_display_name_quoted_escape(self):
        parsed = parse_email_address('"Example \\"User\\"" <user@example.com>')
        self.assertEqual(parsed.display_name, 'Example "User"')

    def test_display_name_unsafe_escape_rejected(self):
        report = validate_email_address('"bad\\x" <user@example.com>')
        self.assertHas(report, DISPLAY_NAME_INVALID)

    def test_display_name_unclosed_quote_rejected(self):
        report = validate_email_address('"bad <user@example.com>')
        self.assertFalse(report.safe)

    def test_unquoted_display_special_rejected(self):
        report = validate_email_address('bad; name <user@example.com>')
        self.assertHas(report, DISPLAY_NAME_INVALID)

    def test_display_name_disabled_by_policy(self):
        policy = DEFAULT_POLICY.replace(allow_display_name=False)
        report = validate_email_address('Example <user@example.com>', policy=policy)
        self.assertHas(report, DISPLAY_NAME_INVALID)

    def test_angle_brackets_required_by_policy(self):
        policy = DEFAULT_POLICY.replace(require_angle_brackets=True)
        report = validate_email_address('user@example.com', policy=policy)
        self.assertHas(report, ADDRESS_SYNTAX)

    def test_multiple_angle_addresses_rejected(self):
        report = validate_email_address('<a@example.com><b@example.com>')
        self.assertHas(report, MULTIPLE_ANGLE_ADDRESSES)

    def test_angle_close_before_open_rejected(self):
        report = validate_email_address('user@example.com> <')
        self.assertFalse(report.safe)

    def test_angle_content_whitespace_rejected(self):
        report = validate_email_address('Example < user@example.com>')
        self.assertHas(report, ADDRESS_SYNTAX)

    def test_comment_rejected(self):
        report = validate_email_address('user(comment)@example.com')
        self.assertHas(report, COMMENT_FORBIDDEN)

    def test_source_route_rejected(self):
        report = validate_email_address('@a,@b:user@example.com')
        self.assertHas(report, SOURCE_ROUTE_FORBIDDEN)

    def test_quoted_local_part_rejected(self):
        report = validate_email_address('"user"@example.com')
        self.assertHas(report, QUOTED_LOCAL_PART)

    def test_ip_literal_rejected(self):
        report = validate_email_address('user@[127.0.0.1]')
        self.assertHas(report, IP_LITERAL_DOMAIN)

    def test_ipv6_literal_rejected(self):
        report = validate_email_address('user@[IPv6:2001:db8::1]')
        self.assertHas(report, IP_LITERAL_DOMAIN)

    def test_numeric_ipv4_domain_rejected(self):
        report = validate_email_address('user@127.0.0.1')
        self.assertHas(report, NUMERIC_IP_DOMAIN)

    def test_empty_local_part_rejected(self):
        report = validate_email_address('@example.com')
        self.assertHas(report, EMPTY_LOCAL_PART)

    def test_empty_domain_rejected(self):
        report = validate_email_address('user@')
        self.assertHas(report, EMPTY_DOMAIN)

    def test_multiple_at_signs_rejected(self):
        report = validate_email_address('a@b@example.com')
        self.assertHas(report, ADDRESS_SYNTAX)

    def test_local_length_boundary_accepts_64_octets(self):
        address = "a" * 64 + "@example.com"
        self.assertTrue(validate_email_address(address).safe)

    def test_local_length_boundary_rejects_65_octets(self):
        report = validate_email_address("a" * 65 + "@example.com")
        self.assertHas(report, LOCAL_PART_TOO_LONG)

    def test_total_length_254_boundary(self):
        local = "a" * 64
        domain = "b" * 63 + "." + "c" * 63 + "." + "d" * 61
        address = local + "@" + domain
        self.assertEqual(len(address.encode("utf-8")), 254)
        self.assertTrue(validate_email_address(address).safe)
        report = validate_email_address(address + "e")
        self.assertHas(report, ADDRESS_TOO_LONG)

    def test_domain_label_63_octets_accepted(self):
        report = validate_email_address('u@' + 'a' * 63 + '.com')
        self.assertTrue(report.safe)

    def test_domain_label_64_octets_rejected(self):
        report = validate_email_address('u@' + 'a' * 64 + '.com')
        self.assertHas(report, DOMAIN_LABEL_TOO_LONG)

    def test_input_limit_is_enforced(self):
        policy = DEFAULT_POLICY.replace(max_address_input_bytes=10)
        report = validate_email_address('user@example.com', policy=policy)
        self.assertHas(report, ADDRESS_INPUT_TOO_LONG)

    def test_malformed_bytes_are_typed_finding(self):
        report = validate_email_address(b'user\xff@example.com')
        self.assertIn(INVALID_UTF8, codes(report))

    def test_parse_malformed_bytes_raises_typed_error(self):
        with self.assertRaises(MailCageError) as caught:
            parse_email_address(b'user\xff@example.com')
        self.assertEqual(caught.exception.code, INVALID_UTF8)

    def test_unpaired_surrogate_rejected(self):
        report = validate_email_address('user' + chr(0xD800) + '@example.com')
        self.assertHas(report, UNPAIRED_SURROGATE)

    def test_surrogate_pair_normalizes_before_encoding(self):
        report = validate_email_address('user' + chr(0xD83D) + chr(0xDE00) + '@example.com')
        self.assertHas(report, INTERNATIONALIZED_LOCAL_PART)
        self.assertNotIn(UNPAIRED_SURROGATE, codes(report))

    def test_bidi_rejected_in_address(self):
        report = validate_email_address('user@exa' + chr(0x202E) + 'mple.com')
        self.assertHas(report, BIDI_CONTROL)

    def test_control_rejected_in_address(self):
        report = validate_email_address('user@exa\x00mple.com')
        self.assertHas(report, CONTROL_CHARACTER)

    def test_unicode_local_part_rejected(self):
        report = validate_email_address('usér@example.com')
        self.assertHas(report, INTERNATIONALIZED_LOCAL_PART)

    def test_punycode_domain_detected_and_normalized(self):
        report = validate_email_address('user@xn--nxasmq6b.example')
        self.assertTrue(report.valid)
        self.assertHas(report, PUNYCODE_DOMAIN)
        self.assertEqual(report.normalized, 'user@xn--nxasmq6b.example')
        self.assertTrue(report.parsed.homograph)

    def test_unicode_domain_normalizes_to_punycode(self):
        report = validate_email_address('user@mañana.example')
        self.assertTrue(report.valid)
        self.assertHas(report, INTERNATIONALIZED_DOMAIN)
        self.assertEqual(report.normalized, 'user@xn--maana-pta.example')

    def test_mixed_script_domain_rejected_by_default(self):
        report = validate_email_address('user@pay' + chr(0x0440) + 'al.com')
        self.assertFalse(report.safe)
        self.assertHas(report, MIXED_SCRIPT_DOMAIN)

    def test_confusable_script_detected(self):
        report = validate_email_address('user@' + chr(0x0430) + '.example')
        self.assertHas(report, CONFUSABLE_SCRIPT_DOMAIN)
        self.assertTrue(report.parsed.homograph)

    def test_strict_policy_makes_warning_unsafe(self):
        policy = DEFAULT_POLICY.replace(strict=True)
        report = validate_email_address('user@xn--nxasmq6b.example', policy=policy)
        self.assertFalse(report.safe)

    def test_strict_parse_raises_on_warning(self):
        policy = DEFAULT_POLICY.replace(strict=True)
        with self.assertRaises(MailCageError) as caught:
            parse_email_address('user@xn--nxasmq6b.example', policy=policy)
        self.assertEqual(caught.exception.code, PUNYCODE_DOMAIN)

    def test_policy_can_reject_punycode(self):
        policy = DEFAULT_POLICY.replace(allow_punycode=False)
        report = validate_email_address('user@xn--nxasmq6b.example', policy=policy)
        self.assertFalse(report.valid)

    def test_policy_can_reject_unicode_domain(self):
        policy = DEFAULT_POLICY.replace(allow_unicode_domain=False)
        report = validate_email_address('user@mañana.example', policy=policy)
        self.assertFalse(report.valid)

    def test_invalid_punycode_rejected(self):
        report = validate_email_address('user@xn--zzzzzzzz.example')
        self.assertFalse(report.valid)

    def test_encoded_word_display_spoof_decoded(self):
        import base64
        token = '=?UTF-8?B?' + base64.b64encode('admin@bank.com'.encode('utf-8')).decode('ascii') + '?='
        report = validate_email_address(token + ' <attacker@evil.test>')
        self.assertHas(report, DISPLAY_NAME_SPOOFING)

    def test_single_label_display_address_spoof_detected(self):
        report = validate_email_address('"ceo@company" <attacker@evil>')
        self.assertHas(report, DISPLAY_NAME_SPOOFING)
        self.assertFalse(report.safe)

    def test_split_encoded_words_in_display_name_are_concatenated(self):
        import base64
        def word(text):
            return '=?UTF-8?B?' + base64.b64encode(text.encode('utf-8')).decode('ascii') + '?='
        display = word('admin@bank.') + ' ' + word('com')
        report = validate_email_address(display + ' <attacker@evil.test>')
        self.assertHas(report, DISPLAY_NAME_SPOOFING)

    def test_unicode_display_address_spoof_detected(self):
        report = validate_email_address('"аdmin@bank.com" <attacker@evil.test>')
        self.assertHas(report, DISPLAY_NAME_SPOOFING)

    def test_normalized_unicode_domain_cannot_expand_beyond_254_octets(self):
        label = 'aü'
        domain = '.'.join([label] * 20) + '.example'
        address = 'a' * 64 + '@' + domain
        self.assertLessEqual(len(address.encode('utf-8')), 254)
        report = validate_email_address(address)
        self.assertHas(report, ADDRESS_TOO_LONG)
        self.assertIsNone(report.normalized)
        self.assertGreater(len(report.parsed.normalized.encode('ascii')), 254)

    def test_parsed_address_is_immutable(self):
        parsed = parse_email_address('user@example.com')
        with self.assertRaises(AttributeError):
            parsed.local_part = 'evil'

    def test_decoded_punycode_format_character_rejected(self):
        report = validate_email_address('user@xn--9ca421n.example')
        self.assertHas(report, DOMAIN_LABEL_SYNTAX)
        self.assertFalse(report.safe)

    def test_decoded_punycode_non_nfc_rejected(self):
        body = ('e' + chr(0x0301)).encode('punycode').decode('ascii')
        report = validate_email_address('user@xn--' + body + '.example')
        self.assertHas(report, DOMAIN_LABEL_SYNTAX)

    def test_decoded_punycode_leading_hyphen_rejected(self):
        report = validate_email_address('user@xn----bga.example')
        self.assertHas(report, DOMAIN_LABEL_SYNTAX)

    def test_decoded_punycode_trailing_hyphen_rejected(self):
        report = validate_email_address('user@xn----9fa.example')
        self.assertHas(report, DOMAIN_LABEL_SYNTAX)

    def test_strict_parse_error_supersedes_earlier_warning(self):
        policy = DEFAULT_POLICY.replace(strict=True)
        with self.assertRaises(MailCageError) as caught:
            parse_email_address('user@xn--nxasmq6b.bad_underscore.example', policy=policy)
        self.assertEqual(caught.exception.code, DOMAIN_LABEL_SYNTAX)

    def test_uppercase_unicode_domain_normalizes_lowercase_punycode(self):
        report = validate_email_address('user@MAÑANA.EXAMPLE')
        self.assertTrue(report.valid)
        self.assertEqual(report.normalized, 'user@xn--maana-pta.example')


class TestGeneratedAddressMatrices(unittest.TestCase):
    pass


def _valid_local_char(char):
    def test(self):
        address = 'u' + char + 'x@example.com'
        self.assertTrue(validate_email_address(address).safe, address)
    return test


for _char in "!#$%&'*+-/=?^_`{|}~":
    add_test(TestGeneratedAddressMatrices, 'test_local_atom_valid_%02x' % ord(_char), _valid_local_char(_char))


def _invalid_local_char(char):
    def test(self):
        report = validate_email_address('u' + char + 'x@example.com')
        self.assertFalse(report.safe)
    return test


for _char in ' \t\r\n"(),:;<>@[\\]':
    add_test(TestGeneratedAddressMatrices, 'test_local_atom_invalid_%02x' % ord(_char), _invalid_local_char(_char))


def _dot_shape(local):
    def test(self):
        report = validate_email_address(local + '@example.com')
        self.assertIn(LOCAL_PART_DOT_SYNTAX, codes(report))
    return test


for _local in ('.user', 'user.', 'u..ser', '...', '.', 'a..'):
    add_test(TestGeneratedAddressMatrices, 'test_local_dot_' + str(len(_local)) + '_' + str(stable_id(_local) % 10000), _dot_shape(_local))


def _domain_shape(domain):
    def test(self):
        report = validate_email_address('user@' + domain)
        self.assertFalse(report.safe)
    return test


for _domain in (
    '.example.com', 'example.com.', 'exa..mple.com', '-example.com', 'example-.com',
    'ex_ample.com', 'example..com', 'example com', 'example/com', 'example\\com',
    'example.com..', 'xn--.example', '-xn--abc.example', 'xn--abc-.example',
):
    add_test(TestGeneratedAddressMatrices, 'test_bad_domain_' + str(stable_id(_domain) % 100000), _domain_shape(_domain))


def _domain_dot_shape(domain):
    def test(self):
        report = validate_email_address('user@' + domain)
        self.assertIn(DOMAIN_DOT_SYNTAX, codes(report))
    return test


for _domain in ('.example.com', 'example.com.', 'exa..mple.com', 'example..com'):
    add_test(TestGeneratedAddressMatrices, 'test_domain_dot_' + str(stable_id(_domain) % 100000), _domain_dot_shape(_domain))


def _cyrillic_case(codepoint):
    def test(self):
        report = validate_email_address('user@pay' + chr(codepoint) + 'al.com')
        self.assertIn(MIXED_SCRIPT_DOMAIN, codes(report))
        self.assertIn(CONFUSABLE_SCRIPT_DOMAIN, codes(report))
        self.assertFalse(report.safe)
    return test


for _codepoint in (0x0430, 0x0435, 0x043E, 0x0440, 0x0441, 0x0445, 0x0456, 0x0458, 0x04CF, 0x051B):
    add_test(TestGeneratedAddressMatrices, 'test_cyrillic_homograph_%04x' % _codepoint, _cyrillic_case(_codepoint))


def _display_attack(shape):
    def test(self):
        report = validate_email_address(shape)
        self.assertFalse(report.safe)
    return test


_display_attacks = (
    '"admin@bank.com" <attacker@evil.test>',
    '"security@example.org" <user@example.com>',
    '"a@b.com" <c@d.com>',
    '"admin@bank.com" <attacker@evil.test> extra',
    '<user@example.com><admin@bank.com>',
    '><user@example.com>',
    'bad\\x <user@example.com>',
    'bad; <user@example.com>',
    '"" <user@example.com>',
    '"   " <user@example.com>',
)
for _shape in _display_attacks:
    add_test(TestGeneratedAddressMatrices, 'test_display_attack_' + str(stable_id(_shape) % 100000), _display_attack(_shape))


def _control_case(codepoint):
    def test(self):
        report = validate_email_address('user@ex' + chr(codepoint) + 'ample.com')
        self.assertIn(CONTROL_CHARACTER, codes(report))
        self.assertFalse(report.safe)
    return test


for _codepoint in (0x00, 0x01, 0x07, 0x08, 0x0B, 0x0C, 0x0E, 0x1F, 0x7F, 0x80, 0x85, 0x9F, 0x2028, 0x2029):
    add_test(TestGeneratedAddressMatrices, 'test_address_control_%04x' % _codepoint, _control_case(_codepoint))


if __name__ == '__main__':
    unittest.main()
