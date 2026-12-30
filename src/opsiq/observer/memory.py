"""Watchdog for the observer's own memory use.

This is a measured limit enforced by the process itself, not by the kernel: an
allocation between two checks can overshoot it.

On macOS the measure is the physical footprint, which counts compressed and
swapped pages. Resident size leaves those out, so on a busy machine a process
could grow far past a limit set against it without ever appearing to.
"""

from __future__ import annotations

import ctypes
import os
import resource
import sys
import threading
import time
from collections.abc import Callable

SOFT_BYTES = 280 * 1024 * 1024  # stop collecting logs
HARD_BYTES = 450 * 1024 * 1024  # end the observer; the command is unaffected


class _Usage(ctypes.Structure):  # struct rusage_info_v0 from <sys/resource.h>
    _fields_ = [("uuid", ctypes.c_uint8 * 16)] + [(name, ctypes.c_uint64) for name in (
        "user_time", "system_time", "idle_wakeups", "interrupt_wakeups", "pageins", "wired_size", "resident_size",
        "phys_footprint", "start_time", "exit_time")]


def _footprint() -> int | None:
    try:
        usage = _Usage()
        libproc = ctypes.CDLL("/usr/lib/libproc.dylib")
        if libproc.proc_pid_rusage(os.getpid(), 0, ctypes.byref(usage)) == 0:
            return int(usage.phys_footprint)
    except (OSError, AttributeError):
        pass
    return None


def resident_bytes() -> int:
    """Memory this process occupies, wherever the system currently keeps it."""
    if sys.platform == "darwin" and (footprint := _footprint()) is not None:
        return footprint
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
