"""Repository hygiene and packaging contract tests."""

from __future__ import annotations

import os
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def git_tracked_files():
    if not (ROOT / '.git').exists():
        return None
    result = subprocess.run(['git', 'ls-files', '-z'], cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    names = [os.fsdecode(part) for part in result.stdout.split(b'\0') if part]
    return names or None


def hygiene_file_list():
    tracked = git_tracked_files()
    if tracked is not None:
        return tracked
    files = []
    for path in ROOT.rglob('*'):
        if not path.is_file() or '.git' in path.parts or '__pycache__' in path.parts:
            continue
        relative = path.relative_to(ROOT).as_posix()
        if relative.startswith(('dist/', 'build/')) or '.egg-info/' in relative:
            continue
        files.append(relative)
    return files


class TestRepositoryHygiene(unittest.TestCase):
    def read(self, relative):
        return (ROOT / relative).read_text(encoding='utf-8')

    def test_required_files_exist(self):
        required = [
            'README.md', 'LICENSE', 'CONTRIBUTING.md', 'SECURITY.md', 'CODE_OF_CONDUCT.md', 'CHANGELOG.md',
            'pyproject.toml', 'MANIFEST.in', '.github/workflows/ci.yml', '.github/workflows/publish.yml',
            'src/pymailcage/py.typed', 'scripts/check_dist.py', 'examples/basic_usage.py',
        ]
        for relative in required:
            self.assertTrue((ROOT / relative).is_file(), relative)

    def test_pyproject_zero_dependencies(self):
        text = self.read('pyproject.toml')
        self.assertIn('dependencies = []', text)
        self.assertIn('requires-python = ">=3.9"', text)
        self.assertIn('pymailcage = "pymailcage.cli:main"', text)
        self.assertIn('version = "1.0.0"', text)

    def test_publish_workflow_uses_oidc_not_token(self):
        text = self.read('.github/workflows/publish.yml')
        self.assertIn('id-token: write', text)
        self.assertIn('environment:', text)
        self.assertIn('name: pypi', text)
        self.assertRegex(text, r'pypa/gh-action-pypi-publish@[0-9a-f]{40}')
        self.assertNotIn('PYPI_TOKEN', text)
        self.assertNotIn('password:', text)

    def test_ci_matrix_includes_supported_versions(self):
        text = self.read('.github/workflows/ci.yml')
        for version in ('3.9', '3.10', '3.11', '3.12', '3.13'):
            self.assertIn(version, text)
        self.assertIn('ubuntu-24.04', text)
        self.assertIn('unittest discover', text)

    def test_license_identity(self):
        self.assertIn('Copyright (c) 2026 draarivpatel-ui', self.read('LICENSE'))

    def test_readme_honest_about_pypi_pending(self):
        self.assertIn('Until the first PyPI release is published', self.read('README.md'))

    def test_readme_documents_security_model(self):
        text = self.read('README.md').lower()
        for term in ('header injection', 'smtp smuggling', 'punycode', 'display-name', 'offline', 'mime'):
            self.assertIn(term, text)

    def test_no_em_or_en_dashes_in_project_text(self):
        for relative in hygiene_file_list():
            path = ROOT / relative
            try:
                text = path.read_text(encoding='utf-8')
            except UnicodeDecodeError:
                continue
            self.assertNotIn('\u2014', text, relative)
            self.assertNotIn('\u2013', text, relative)

    def test_no_private_paths_or_personal_mailboxes(self):
        forbidden = ('/' + 'Users' + '/', '@' + 'gmail.com')
        for relative in hygiene_file_list():
            try:
                text = (ROOT / relative).read_text(encoding='utf-8')
            except UnicodeDecodeError:
                continue
            for item in forbidden:
                self.assertNotIn(item, text, relative)

    def test_no_coauthor_marker(self):
        for relative in hygiene_file_list():
            try:
                text = (ROOT / relative).read_text(encoding='utf-8')
            except UnicodeDecodeError:
                continue
            self.assertNotIn('Co-Authored-' + 'By:', text, relative)

    def test_no_bytecode_or_build_outputs_listed(self):
        offenders = [name for name in hygiene_file_list() if '__pycache__' in name or name.endswith(('.pyc', '.pyo')) or name.startswith(('dist/', 'build/')) or '.egg-info/' in name]
        self.assertEqual(offenders, [])

    def test_gitignore_excludes_build_outputs(self):
        text = self.read('.gitignore')
        for entry in ('__pycache__/', 'build/', 'dist/', '*.egg-info/'):
            self.assertIn(entry, text)

    def test_public_package_imports(self):
        import pymailcage
        for name in ('audit_headers', 'sanitize_header_value', 'encode_header_word', 'validate_header_name', 'validate_email_address', 'parse_email_address', 'normalize_email_address', 'validate_mime_boundary', 'sanitize_content_disposition_filename', 'audit_spf_record', 'audit_dmarc_record', 'audit_dkim_record', 'MailPolicy', 'MailCageError'):
            self.assertTrue(hasattr(pymailcage, name), name)

    def test_no_runtime_third_party_imports(self):
        forbidden_prefixes = ('import yaml', 'from yaml', 'import dns', 'from dns', 'import requests', 'from requests', 'import cryptography', 'from cryptography')
        offenders = []
        for path in (ROOT / 'src' / 'pymailcage').glob('*.py'):
            for line in path.read_text(encoding='utf-8').splitlines():
                stripped = line.strip()
                if stripped.startswith(forbidden_prefixes):
                    offenders.append((path.name, stripped))
        self.assertEqual(offenders, [])

    def test_git_files_hygiene_when_repository_initialized(self):
        if not (ROOT / '.git').exists():
            self.skipTest('git repository not initialized yet')
        files = git_tracked_files()
        self.assertTrue(files)
        self.assertFalse(any('__pycache__' in name or name.endswith(('.pyc', '.pyo')) for name in files))
        self.assertFalse(any(name.startswith(('dist/', 'build/')) or '.egg-info/' in name for name in files))


if __name__ == '__main__':
    unittest.main()
