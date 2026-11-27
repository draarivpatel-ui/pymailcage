"""Command line interface behavior and output neutralization tests."""

from __future__ import annotations

import json
import unittest

from helpers import rsa_record, run_cli


class TestCli(unittest.TestCase):
    def test_version(self):
        result = run_cli(['--version'])
        self.assertEqual(result.returncode, 0)
        self.assertIn(b'pymailcage 1.0.0', result.stdout)

    def test_check_address_safe_exit_zero(self):
        result = run_cli(['check-address', 'user@example.com'])
        self.assertEqual(result.returncode, 0)
        self.assertIn(b'safe: yes', result.stdout)

    def test_check_address_unsafe_exit_one(self):
        result = run_cli(['check-address', 'bad input'])
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'safe: no', result.stdout)

    def test_check_address_json(self):
        result = run_cli(['check-address', 'user@example.com', '--json'])
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout.decode('ascii'))
        self.assertTrue(data['safe'])
        self.assertEqual(data['normalized'], 'user@example.com')

    def test_global_json_before_command(self):
        result = run_cli(['--json', 'check-address', 'user@example.com'])
        self.assertEqual(result.returncode, 0)
        self.assertTrue(json.loads(result.stdout.decode('ascii'))['safe'])

    def test_strict_warning_exit_one(self):
        result = run_cli(['check-address', 'user@xn--nxasmq6b.example', '--strict'])
        self.assertEqual(result.returncode, 1)

    def test_warning_non_strict_exit_zero(self):
        result = run_cli(['check-address', 'user@xn--nxasmq6b.example'])
        self.assertEqual(result.returncode, 0)

    def test_check_address_stdin(self):
        result = run_cli(['check-address', '-'], b'user@example.com\n')
        self.assertEqual(result.returncode, 0)

    def test_audit_headers_stdin(self):
        result = run_cli(['audit-headers'], b'Subject: hello\r\n')
        self.assertEqual(result.returncode, 0)

    def test_audit_headers_attack_stdin(self):
        result = run_cli(['audit-headers'], b'Subject: x\n.\nMAIL FROM:<evil@example.com>\n')
        self.assertEqual(result.returncode, 1)

    def test_audit_spf_safe(self):
        result = run_cli(['audit-spf', 'v=spf1 -all'])
        self.assertEqual(result.returncode, 0)

    def test_audit_spf_plus_all_unsafe(self):
        result = run_cli(['audit-spf', 'v=spf1 +all', '--json'])
        self.assertEqual(result.returncode, 1)
        data = json.loads(result.stdout.decode('ascii'))
        self.assertEqual(data['code'], 'PYMAILCAGE_SPF_ALL_PASS')

    def test_audit_dmarc_safe(self):
        result = run_cli(['audit-dmarc', 'v=DMARC1; p=reject; rua=mailto:a@example.com'])
        self.assertEqual(result.returncode, 0)

    def test_audit_dmarc_none_unsafe(self):
        result = run_cli(['audit-dmarc', 'v=DMARC1; p=none; rua=mailto:a@example.com'])
        self.assertEqual(result.returncode, 1)

    def test_audit_dkim_safe(self):
        result = run_cli(['audit-dkim', rsa_record(2048)])
        self.assertEqual(result.returncode, 0)

    def test_audit_dkim_revoked_strict_unsafe(self):
        result = run_cli(['audit-dkim', 'v=DKIM1; p=', '--strict'])
        self.assertEqual(result.returncode, 1)

    def test_unknown_command_exit_two(self):
        result = run_cli(['wat'])
        self.assertEqual(result.returncode, 2)
        self.assertIn(b'error:', result.stderr)

    def test_missing_command_exit_two(self):
        result = run_cli([])
        self.assertEqual(result.returncode, 2)

    def test_control_in_unrecognized_argument_neutralized(self):
        result = run_cli(['check-address', 'x@example.com', 'bad\x1b[31m'])
        self.assertEqual(result.returncode, 2)
        self.assertNotIn(b'\x1b', result.stderr)
        self.assertNotIn(b'\r', result.stderr.replace(b'\r\n', b''))

    def test_json_output_ascii_escaped(self):
        result = run_cli(['check-address', 'user@mañana.example', '--json'])
        self.assertEqual(result.returncode, 0)
        self.assertTrue(all(byte < 128 for byte in result.stdout))

    def test_header_json_contains_finding_fields(self):
        result = run_cli(['audit-headers', '--json'], b'Subject: x\n\n')
        data = json.loads(result.stdout.decode('ascii'))
        self.assertIn('findings', data)
        self.assertIn('stats', data)

    def test_spf_strict_softfail_exit_one(self):
        result = run_cli(['audit-spf', 'v=spf1 ~all', '--strict'])
        self.assertEqual(result.returncode, 1)

    def test_dmarc_missing_rua_nonstrict_zero(self):
        result = run_cli(['audit-dmarc', 'v=DMARC1; p=reject'])
        self.assertEqual(result.returncode, 0)

    def test_help_exit_zero(self):
        result = run_cli(['--help'])
        self.assertEqual(result.returncode, 0)
        self.assertIn(b'check-address', result.stdout)


if __name__ == '__main__':
    unittest.main()
