"""Validate built wheel and sdist contents using only the standard library."""

from __future__ import annotations

import sys
import tarfile
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DIST = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "dist"


def fail(message: str) -> None:
    raise SystemExit("distribution check failed: " + message)


def main() -> int:
    wheels = sorted(DIST.glob("*.whl"))
    sdists = sorted(DIST.glob("*.tar.gz"))
    if len(wheels) != 1:
        fail("expected exactly one wheel")
    if len(sdists) != 1:
        fail("expected exactly one sdist")

    with zipfile.ZipFile(str(wheels[0])) as wheel:
        names = wheel.namelist()
    if not any(name.endswith("pymailcage/py.typed") for name in names):
        fail("py.typed missing from wheel")
    forbidden = [
        name for name in names
        if name.startswith("tests/") or "/tests/" in name or "__pycache__" in name or name.endswith((".pyc", ".pyo"))
    ]
    if forbidden:
        fail("wheel contains test or bytecode files: " + repr(forbidden[:4]))
    modules = [name for name in names if name.endswith(".py") and name.startswith("pymailcage/")]
    if len(modules) < 8:
        fail("wheel does not contain the expected package modules")
    if not any(name.endswith("pymailcage/cli.py") for name in names):
        fail("CLI module missing from wheel")

    with tarfile.open(str(sdists[0]), "r:gz") as sdist:
        sdist_names = sdist.getnames()
    if not any(name.endswith("pymailcage/py.typed") for name in sdist_names):
        fail("py.typed missing from sdist")
    if not any(name.endswith("README.md") for name in sdist_names):
        fail("README.md missing from sdist")
    if not any(name.endswith("tests/test_headers.py") for name in sdist_names):
        fail("test suite missing from sdist")
    if not any(name.endswith("examples/basic_usage.py") for name in sdist_names):
        fail("examples missing from sdist")
    if any("__pycache__" in name or name.endswith((".pyc", ".pyo")) for name in sdist_names):
        fail("sdist contains bytecode cache files")
    print("distribution check passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
