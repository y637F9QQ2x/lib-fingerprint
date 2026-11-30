"""Test bootstrap: put the fake Binary Ninja API first on sys.path before anything imports it."""

from __future__ import annotations

import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
FAKE_BN_DIR = TESTS_DIR / "fake_binaryninja"

# A real Binary Ninja that was imported (for example by a site hook) must not leak in.
for _name in [name for name in sys.modules if name == "binaryninja" or name.startswith("binaryninja.")]:
    del sys.modules[_name]
if str(FAKE_BN_DIR) in sys.path:
    sys.path.remove(str(FAKE_BN_DIR))
sys.path.insert(0, str(FAKE_BN_DIR))
if str(REPO_ROOT) not in sys.path:
    # Makes the inner package importable as ``lib_fingerprint`` for the tests.
    sys.path.insert(1, str(REPO_ROOT))

import binaryninja  # noqa: E402  (must come after the sys.path change)
import pytest  # noqa: E402

if not getattr(binaryninja, "IS_FAKE_BINARYNINJA", False):
    raise RuntimeError(f"tests must run against the fake binaryninja, got {binaryninja.__file__}")


@pytest.fixture(autouse=True)
def fake_bn():
    """The fake API module, reset before and after every test."""
    binaryninja.reset_fake_state()
    yield binaryninja
    binaryninja.reset_fake_state()
