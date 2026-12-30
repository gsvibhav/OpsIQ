"""Entry point of the observer process.

If the wrapper disappears (control pipe closes) the whole observer process group
is killed, even when the event loop is blocked, so nothing is orphaned.
"""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import os
import signal
import threading
import time
from typing import Any

from ..security import describe_exception
from .protocol import Observation, ObservationSpec, decode, encode

HEARTBEAT_SECONDS = 0.5
PARENT_GONE_GRACE = 2.0


def _take_over_standard_streams() -> tuple[int, int]:
    """Move the protocol pipes away from 0/1 so stray prints cannot corrupt them."""
    control, status = os.dup(0), os.dup(1)
    null = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(null, fd)
    os.set_blocking(status, False)  # never block the observer on a slow reader
    return control, status


def _read_control(control: int, loop: asyncio.AbstractEventLoop, queue: asyncio.Queue[dict[str, Any]]) -> None:
    try:
        with os.fdopen(control, "rb") as stream:
            for line in stream:
                loop.call_soon_threadsafe(queue.put_nowait, decode(line))
    finally:
        time.sleep(PARENT_GONE_GRACE)
        os.killpg(os.getpgrp(), signal.SIGKILL)  # we lead our own session


def _bounded(lines: tuple[str, ...]) -> list[str]:
    """Keep the final message well inside the protocol's line limit."""
    return [line[:300] for line in lines[:60]]


async def _serve(backend: str, control: int, status: int) -> None:
    def send(**message: Any) -> None:
        view, give_up = memoryview(encode(message)), time.monotonic() + 1.0
        with contextlib.suppress(OSError):
            while view and time.monotonic() < give_up:
                try:
                    view = view[os.write(status, view) :]  # a long message may go in pieces
                except BlockingIOError:
                    time.sleep(0.01)

    async def heartbeat() -> None:
        while True:
            send(type="alive")
            await asyncio.sleep(HEARTBEAT_SECONDS)

    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=16)
    threading.Thread(target=_read_control, args=(control, asyncio.get_running_loop(), queue), daemon=True).start()
    beat = asyncio.create_task(heartbeat())
    try:
        init = await queue.get()
        module, _, factory = backend.partition(":")
        observation: Observation = getattr(importlib.import_module(module), factory)()
        init.pop("type")
        init["argv"], init["namespaces"] = tuple(init["argv"]), tuple(init["namespaces"])
        await observation.start(ObservationSpec(**init))
        send(type="ready", run_id=getattr(observation, "run_id", None))
        while True:
            message = await queue.get()
            if message["type"] == "command_finished":
                await observation.command_finished(int(message["code"]))
            elif message["type"] == "finish":
                summary = await observation.finish(float(message["budget"]))
                send(type="done", health=summary.health.value, notes=list(summary.notes)[:24], gaps=summary.gaps,
                     attribution=list(summary.attribution), report=_bounded(summary.report))
                return
    except Exception as exc:  # noqa: BLE001 - report the type only, never the message
        send(type="failed", error=str(describe_exception(exc)))
    finally:
        beat.cancel()


def main(backend: str) -> None:
    control, status = _take_over_standard_streams()
    try:
        asyncio.run(_serve(backend, control, status))
    finally:
        os._exit(0)  # do not wait for threads a backend may have left behind
