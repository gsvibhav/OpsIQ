"""The memory watchdog, classification of API errors and replay detection."""

import subprocess
import sys
from pathlib import Path

from opsiq.k8s.errors import ApiError, Category, backoff
from opsiq.k8s.logs import Replay

SRC = str(Path(__file__).parents[2] / "src")


def watchdog(soft, hard):
    code = f"""
import sys, time
sys.path.insert(0, {SRC!r})
from opsiq.observer.memory import watch_memory
watch_memory(lambda: print("soft", flush=True), soft={soft}, hard={hard}, interval=0.01)
time.sleep(0.3)
"""
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)


def test_soft_limit_notifies_once():
    result = watchdog(1, 1 << 40)
    assert result.returncode == 0 and result.stdout == "soft\n"


def test_hard_limit_ends_the_process():
    assert watchdog(1, 2).returncode == 70


def test_watchdog_acts_on_real_allocations():
    """Memory the process actually touches, not thresholds set below what it already uses."""
    code = f"""
import os, sys, time
sys.path.insert(0, {SRC!r})
from opsiq.observer.memory import resident_bytes, watch_memory
start = resident_bytes()
watch_memory(lambda: print("soft", flush=True), soft=start + (64 << 20), hard=start + (192 << 20), interval=0.01)
held = []
for step in range(40):
    held.append(os.urandom(8 << 20))  # incompressible: macOS would otherwise compress it out of the resident size
    print(step, flush=True)
    time.sleep(0.2)  # twenty checks per step, so a busy machine cannot make the watchdog miss several
"""
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    printed = result.stdout.split()
    assert result.returncode == 70 and "soft" in printed, result.stderr
    assert 6 <= printed.index("soft") <= 12 and int(printed[-1]) <= 27, printed


def test_status_codes_are_classified():
    expected = {401: Category.UNAUTHORIZED, 403: Category.FORBIDDEN, 404: Category.NOT_FOUND,
                410: Category.EXPIRED, 429: Category.THROTTLED, 500: Category.SERVER, 400: Category.REJECTED}
    assert {status: ApiError.from_status(status).category for status in expected} == expected
    assert ApiError.from_status(429, "7").retry_after == 7 and ApiError.from_status(429, "9999").retry_after == 30
    assert ApiError.from_status(429, "soon").retry_after is None


def test_backoff_is_bounded_and_honours_retry_after():
    assert all(backoff(n) <= 12 for n in range(100)) and backoff(0, retry_after=20) == 20


def test_replayed_lines_are_refused_and_out_of_order_lines_are_not_lost():
    def line(second, text="x"):
        return f"2030-01-01T00:00:{second:02d}.5Z {text}"

    replay = Replay()
    assert all(replay.accept(line(s)) for s in (1, 3, 2))  # stdout and stderr can interleave out of order
    replay.reconnect()
    assert not any(replay.accept(line(s)) for s in (1, 3, 2))
    assert replay.accept(line(3, "same instant, new text")) and replay.accept(line(4))
    assert replay.duplicates == 3 and not replay.unverified
    replay.reconnect()
    assert replay.accept(line(50)) and replay.unverified
