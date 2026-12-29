"""Signal handling and the wrapped command. No shell, no pipes: fds are inherited."""

from __future__ import annotations

import contextlib
import os
import signal
import subprocess
from types import FrameType

from .environment import command_environment

FORWARDED = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)


def reserve_standard_fds() -> None:
    """If 0, 1 or 2 is closed, occupy it so our pipes cannot land there.

    The placeholder is not inheritable, so the command still sees it closed.
    """
    for fd in (0, 1, 2):
        try:
            os.fstat(fd)
        except OSError:
            os.open(os.devnull, os.O_RDWR)  # returns the lowest free fd


def _terminal_already_delivered(signum: int) -> bool:
    """Ctrl-C and Ctrl-\\ go to the whole foreground group, the command included."""
    if signum not in (signal.SIGINT, signal.SIGQUIT):
        return False
    try:
        fd = os.open("/dev/tty", os.O_RDONLY | os.O_NOCTTY)
    except OSError:
        return False  # no controlling terminal, e.g. a CI agent
    try:
        return os.tcgetpgrp(fd) == os.getpgrp()
    except OSError:
        return False
    finally:
        os.close(fd)


def restore_child_status() -> None:
    """With SIGCHLD ignored, exit statuses are discarded and read back as success."""
    if signal.getsignal(signal.SIGCHLD) is signal.SIG_IGN:
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)


class Signals:
    def __init__(self) -> None:
        self.received: list[int] = []
        self._pid: int | None = None
        self._undelivered: list[int] = []
        self._previous: dict[int, object] = {}

    def install(self) -> None:
        for signum in FORWARDED:
            if signal.getsignal(signum) is signal.SIG_IGN:
                continue  # keep it ignored, for us and (by inheritance) for the command
            self._previous[signum] = signal.signal(signum, self._handle)

    def restore(self) -> None:
        for signum, handler in self._previous.items():
            signal.signal(signum, handler)  # type: ignore[arg-type]

    def attach(self, pid: int) -> None:
        self._pid = pid
        while self._undelivered:  # arrived while the command was being started
            self._send(self._undelivered.pop(0))

    def detach(self) -> None:
        self._pid = None
        self._undelivered.clear()

    def _handle(self, signum: int, frame: FrameType | None) -> None:
        self.received.append(signum)
        if self._pid is None:
            self._undelivered.append(signum)
        elif not _terminal_already_delivered(signum):
            self._send(signum)

    def _send(self, signum: int) -> None:
        if self._pid is not None:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(self._pid, signum)


def spawn(argv: list[str]) -> subprocess.Popen[bytes]:
    # close_fds=False keeps descriptors the caller passed in (e.g. /dev/fd/63 from
    # process substitution). Python's own descriptors are non-inheritable.
    return subprocess.Popen(argv, close_fds=False, env=command_environment())  # noqa: S603 - running it is the purpose
