"""Wrapper-side handle of the observer process. Every operation is time-bounded."""

from __future__ import annotations

import contextlib
import os
import re
import select
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import asdict
from typing import Any

from ..observer.protocol import MAX_LINE, Health, ObservationSpec, Summary, decode, encode
from .environment import command_environment

_SAFE_ERROR = re.compile(r"[A-Za-z0-9_]{1,64}( status=\d{1,3})?")
_SAFE_NOTE = re.compile(r"[a-z_]{1,40}")
_SAFE_RUN = re.compile(r"run-\d{8}T\d{6}Z-[0-9a-f]{8}")
_POLL = 0.02


def _bootstrap(backend: str) -> list[str]:
    # Replace sys.path before importing anything, so a module planted in the
    # current directory cannot be picked up.
    path = [p for p in sys.path if p]
    code = f"import sys; sys.path[:] = {path!r}; from opsiq.observer.process import main; main({backend!r})"
    return [sys.executable, "-c", code]


class ObserverHost:
    def __init__(self, backend: str) -> None:
        self.ready = False
        self.failure: str | None = None  # "failed" or "crashed"
        self.error = ""
        self.summary: Summary | None = None
        self.run_id: str | None = None
        self._buffer = b""
        self._last_seen = time.monotonic()
        self._closed = False
        self._process = subprocess.Popen(  # noqa: S603
            _bootstrap(backend),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=command_environment(),  # auth plugins see what the command sees
            start_new_session=True,  # no terminal, no terminal signals, killable as a group
        )
        assert self._process.stdin and self._process.stdout
        self._to = self._process.stdin.fileno()
        self._from = self._process.stdout.fileno()
        os.set_blocking(self._to, False)
        os.set_blocking(self._from, False)

    @property
    def pid(self) -> int:
        return self._process.pid

    def begin(self, spec: ObservationSpec, deadline: float) -> None:
        self._send({"type": "init", **asdict(spec)}, deadline)

    def wait_ready(self, deadline: float, interrupted: Callable[[], bool]) -> bool:
        while not (self.ready or self.failure or interrupted()) and time.monotonic() < deadline:
            self._pump(min(_POLL, max(0.0, deadline - time.monotonic())))
        return self.ready

    def command_finished(self, exit_code: int, budget: float) -> None:
        deadline = time.monotonic() + 1.0
        self._send({"type": "command_finished", "code": exit_code}, deadline)
        self._send({"type": "finish", "budget": budget}, deadline)

    def poll(self) -> None:
        """Read whatever has arrived, such as a late ready message."""
        self._pump(0)

    def wait_done(self, cap: float, heartbeat_timeout: float, cancelled: Callable[[], bool]) -> str:
        """Return completed, failed, crashed, hung, timeout or cancelled."""
        started = time.monotonic()
        self._pump(0)  # discard the backlog of heartbeats before judging liveness
        self._last_seen = time.monotonic()
        while True:
            if self.summary is not None:
                return "completed"
            if self.failure:
                return self.failure
            now = time.monotonic()
            if cancelled():
                return "cancelled"
            if now - started >= cap:
                return "timeout"
            if now - self._last_seen >= heartbeat_timeout:
                return "hung"
            self._pump(_POLL)

    def close(self) -> None:
        """Kill the observer and anything it started, then reap it. Safe to repeat."""
        if self._closed:
            return
        self._closed = True
        # Kill the group BEFORE reaping: an unreaped leader keeps the group id ours.
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(self._process.pid, signal.SIGKILL)
        for stream in (self._process.stdin, self._process.stdout):
            with contextlib.suppress(OSError):
                if stream:
                    stream.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            self._process.wait(timeout=2)

    # ------------------------------------------------------------------ internals
    def _send(self, message: dict[str, Any], deadline: float) -> None:
        view = memoryview(encode(message))
        while view and not self.failure:
            try:
                view = view[os.write(self._to, view) :]
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    # a half-written message would corrupt the stream
                    self.error, self.failure = "SendTimeout", "failed"
                    return
                select.select([], [self._to], [], _POLL)
            except OSError:
                self.failure = "crashed"

    def _pump(self, timeout: float) -> None:
        if self.failure or self.summary is not None:
            return
        if not select.select([self._from], [], [], timeout)[0]:
            return
        try:
            data = os.read(self._from, MAX_LINE)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        if not data:
            self.failure = "crashed"
            return
        *lines, self._buffer = (self._buffer + data).split(b"\n")
        for line in lines:
            self._handle(line)
        if len(self._buffer) > MAX_LINE:
            self._reject()

    def _handle(self, line: bytes) -> None:
        try:
            message = decode(line)
            kind = message["type"]
            if kind == "ready":
                self.ready = True
                run_id = message.get("run_id")
                if isinstance(run_id, str) and _SAFE_RUN.fullmatch(run_id):
                    self.run_id = run_id
            elif kind == "failed":
                error = str(message.get("error", ""))
                self.error = error if _SAFE_ERROR.fullmatch(error) else "Error"
                self.failure = "failed"
            elif kind == "done":
                notes = tuple(n for n in message.get("notes", [])[:24] if _SAFE_NOTE.fullmatch(str(n)))
                matched, probable, ambiguous = (max(0, int(n)) for n in message.get("attribution", (0, 0, 0)))
                gaps = max(0, int(message.get("gaps", 0)))
                report = tuple(str(line)[:300] for line in message.get("report", [])[:60])
                self.summary = Summary(Health(message["health"]), notes, gaps, (matched, probable, ambiguous), report)
            self._last_seen = time.monotonic()
        except (ValueError, TypeError, KeyError):
            self._reject()

    def _reject(self) -> None:
        self.error, self.failure, self._buffer = "ProtocolError", "failed", b""
