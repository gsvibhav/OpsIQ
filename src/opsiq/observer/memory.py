"""Watchdog for the observer's own memory use.

This is a measured limit enforced by the process itself, not by the kernel: an
allocation between two checks can overshoot it. On macOS only the peak resident
size is available, so usage never appears to fall.
"""

from __future__ import annotations

import os
import resource
import sys
import threading
import time
from collections.abc import Callable

SOFT_BYTES = 280 * 1024 * 1024  # stop collecting logs
HARD_BYTES = 450 * 1024 * 1024  # end the observer; the command is unaffected


def resident_bytes() -> int:
    try:
        with open("/proc/self/statm", "rb") as handle:
            return int(handle.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError):
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak if sys.platform == "darwin" else peak * 1024


def watch_memory(
    on_soft: Callable[[], None],
    *,
    soft: int = SOFT_BYTES,
    hard: int = HARD_BYTES,
    interval: float = 0.2,
) -> None:
    def run() -> None:
        warned = False
        while True:
            used = resident_bytes()
            if used >= hard:
                os._exit(70)
            if used >= soft and not warned:
                warned = True
                on_soft()
            time.sleep(interval)

    threading.Thread(target=run, daemon=True).start()
