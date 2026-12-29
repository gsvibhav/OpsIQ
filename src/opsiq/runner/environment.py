"""Give the command the environment OpsIQ was started with.

Python and macOS add variables to the process at start-up (LC_CTYPE in a C or
empty locale, PEP 538; CoreFoundation and venv launcher variables), which
children would inherit. The kernel still holds what we were started with, so
those variables are restored from there.
"""

from __future__ import annotations

import ctypes
import os
import sys

_CTL_KERN, _KERN_PROCARGS2 = 1, 49  # macOS sysctl
_ADDED_AT_STARTUP = (b"LC_CTYPE", b"__CF_USER_TEXT_ENCODING")


def _initial_entries() -> list[bytes] | None:
    try:
        if sys.platform.startswith("linux"):
            with open("/proc/self/environ", "rb") as stream:
                return stream.read().split(b"\0")
        if sys.platform == "darwin":
            return _darwin_entries()
    except (OSError, ValueError, AttributeError):
        pass
    return None


def _darwin_entries() -> list[bytes] | None:
    libc = ctypes.CDLL(None, use_errno=True)
    name = (ctypes.c_int * 3)(_CTL_KERN, _KERN_PROCARGS2, os.getpid())
    size = ctypes.c_size_t(0)
    if libc.sysctl(name, 3, None, ctypes.byref(size), None, 0):
        return None
    buffer = ctypes.create_string_buffer(size.value)
    if libc.sysctl(name, 3, buffer, ctypes.byref(size), None, 0):
        return None
    raw = buffer.raw[: size.value]
    argc = int.from_bytes(raw[:4], sys.byteorder)
    # layout: argc, executable path, NUL padding, argv[argc], environment, empty string
    _, _, rest = raw[4:].partition(b"\0")
    parts = rest.lstrip(b"\0").split(b"\0")[argc:]
    return parts[: parts.index(b"")] if b"" in parts else parts


def command_environment() -> dict[bytes, bytes]:
    environment = dict(os.environb)
    # Added by the macOS framework-Python launcher, before the interpreter starts.
    # A wrapped Python command would otherwise believe it runs in OpsIQ's venv.
    environment.pop(b"__PYVENV_LAUNCHER__", None)
    entries = _initial_entries()
    if entries is None:
        return environment  # cannot tell; leave as is
    started_with = dict(e.split(b"=", 1) for e in entries if b"=" in e)
    for name in _ADDED_AT_STARTUP:
        if name in started_with:
            environment[name] = started_with[name]
        else:
            environment.pop(name, None)
    return environment
