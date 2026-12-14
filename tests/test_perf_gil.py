"""Opt-in responsiveness check (``LIB_FINGERPRINT_PERF=1``): a scan never holds the GIL for long.

Python's regular expressions and searches hold the GIL for a whole call, so
one call over a 64 MiB chunk froze Binary Ninja's UI although the scan runs
in a background task. A ticker thread measures the longest gap between its
1 ms ticks while one 64 MiB region is scanned. This is a wall-clock check,
so it is skipped by default.
"""

from __future__ import annotations

import os
import threading
import time

import pytest

from lib_fingerprint.core.scanner import Scanner
from lib_fingerprint.core.signatures import SIGNATURES

pytestmark = pytest.mark.skipif(
    os.environ.get("LIB_FINGERPRINT_PERF") != "1", reason="wall-clock check; set LIB_FINGERPRINT_PERF=1 to run it"
)

SIZE = 64 << 20
MAX_GAP = 0.1


def longest_gap(work) -> float:
    """The longest time another thread had to wait for the GIL while ``work()`` ran."""
    gap = [0.0]
    done = threading.Event()

    def tick() -> None:
        last = time.perf_counter()
        while not done.is_set():
            time.sleep(0.001)
            now = time.perf_counter()
            gap[0] = max(gap[0], now - last)
            last = now

    thread = threading.Thread(target=tick, daemon=True)
    thread.start()
    try:
        work()
    finally:
        done.set()
        thread.join()
    return gap[0]


def build(kind: str) -> bytes:
    if kind == "zeros":
        return bytes(SIZE)
    if kind == "paths":
        unit = b"/abc-def-ghi-jkl"
    elif kind == "digit runs":  # each run is a long \d+ start for the libssh pattern; the windows merge
        unit = b"1" * 300 + b" (c) 2003-"
    else:  # a version-like anchor every 300 bytes: the anchor windows merge into one
        unit = b"1.0." + bytes(296)
    return unit * (SIZE // len(unit))


@pytest.mark.parametrize("kind", ["zeros", "paths", "dense anchors", "digit runs"])
def test_a_64_mib_scan_never_blocks_other_threads_for_long(kind):
    data = build(kind)
    gap = longest_gap(lambda: Scanner(SIGNATURES).feed(data))
    assert gap < MAX_GAP, f"{kind}: another thread waited {gap:.3f} s for the GIL"
