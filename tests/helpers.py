"""Shared helpers for the pymailcage test suite."""

from __future__ import annotations

import base64
import hashlib
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def codes(report):
    return tuple(item.code for item in report.findings)


def severities(report):
    return tuple(item.severity for item in report.findings)


def stable_id(value):
    digest = hashlib.sha256(repr(value).encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")


def add_test(cls, name, function):
    function.__name__ = name
    setattr(cls, name, function)


def der_length(length):
    if length < 128:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 + len(raw)]) + raw


def der_tlv(tag, content):
    return bytes([tag]) + der_length(len(content)) + content


def der_integer(value):
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big") or b"\x00"
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return der_tlv(0x02, raw)


def rsa_pkcs1_der(bits):
    modulus = (1 << (bits - 1)) + 123456789
    return der_tlv(0x30, der_integer(modulus) + der_integer(65537))


def rsa_record(bits, prefix="v=DKIM1; k=rsa; p="):
    return prefix + base64.b64encode(rsa_pkcs1_der(bits)).decode("ascii")


def run_cli(arguments, stdin=b""):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    return subprocess.run(
        [sys.executable, "-m", "pymailcage"] + list(arguments),
        input=stdin,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(ROOT),
        env=env,
        check=False,
    )
