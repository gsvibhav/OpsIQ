"""Misbehaving observer backends. Each records its process ids in $OPSIQ_TEST_DIR."""

import asyncio
import os
import subprocess
import time
from pathlib import Path

from opsiq.observer.protocol import Health, Summary

SECRET = "password=CANARY-observer-secret"


def _record(name: str, pid: int) -> None:
    folder = os.environ.get("OPSIQ_TEST_DIR")
    if folder:
        (Path(folder) / name).write_text(str(pid))


class Base:
    health = Health.UNKNOWN

    async def start(self, spec):
        _record("observer.pid", os.getpid())

    async def command_finished(self, exit_code):
        _record("command_finished", exit_code)

    async def finish(self, budget):
        return Summary(self.health)


class Healthy(Base):
    health = Health.HEALTHY


class Unhealthy(Base):
    health = Health.UNHEALTHY


class StartRaises(Base):
    async def start(self, spec):
        raise RuntimeError(SECRET)


class StartBlocks(Base):  # blocked event loop: no heartbeat, no ready
    async def start(self, spec):
        await super().start(spec)
        time.sleep(3600)


class StartAwaits(Base):  # alive but never ready
    async def start(self, spec):
        await super().start(spec)
        await asyncio.sleep(3600)


class CrashOnStart(Base):
    async def start(self, spec):
        await super().start(spec)
        os._exit(9)


class CrashMidway(Base):
    async def start(self, spec):
        await super().start(spec)
        asyncio.get_running_loop().call_later(0.2, os._exit, 9)


class FinishRaises(Base):
    async def finish(self, budget):
        raise RuntimeError(SECRET)


class FinishBlocks(Base):
    async def finish(self, budget):
        time.sleep(3600)


class FinishAwaits(Base):  # heartbeats continue, so only the cap can end it
    async def finish(self, budget):
        await asyncio.sleep(3600)


class Noisy(Base):  # must not reach the terminal or corrupt the protocol
    async def start(self, spec):
        await super().start(spec)
        print(SECRET, flush=True)
        os.write(1, SECRET.encode())
        os.write(2, SECRET.encode())
        subprocess.run(["sh", "-c", f"echo {SECRET}; echo {SECRET} >&2"], check=False)


class ReadsStdin(Base):
    async def start(self, spec):
        await super().start(spec)
        _record("stdin_bytes", len(os.read(0, 1000)))


class SpawnsChild(FinishBlocks):  # a helper such as an auth plugin must die too
    async def start(self, spec):
        await super().start(spec)
        _record("grandchild.pid", subprocess.Popen(["sleep", "300"]).pid)


class RecordsSpec(Base):
    async def start(self, spec):
        await super().start(spec)
        folder = Path(os.environ["OPSIQ_TEST_DIR"])
        (folder / "spec").write_bytes(repr((spec.argv, spec.facts_only, spec.observe_timeout)).encode())


class Floods(Healthy):  # fills the status pipe while the wrapper is not reading it
    async def start(self, spec):
        await super().start(spec)
        from opsiq.observer import process

        process.HEARTBEAT_SECONDS = 0
