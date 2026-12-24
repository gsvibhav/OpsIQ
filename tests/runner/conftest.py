import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[2]
STUB = "opsiq.observer.stub:create"


def fake(name):
    return f"tests.fakes.observers:{name}"


def entry(backend=STUB, timings=""):
    """Argument vector that runs the real CLI with a chosen backend and timings."""
    return [
        sys.executable, "-c",
        f"import sys; sys.path[:] = [{str(ROOT / 'src')!r}, {str(ROOT)!r}] + [p for p in sys.path if p]\n"
        "from opsiq.cli.main import main\nfrom opsiq.runner import Timings\n"
        f"main(backend={backend!r}, timings=Timings({timings}))",
    ]


class Cli:
    def __init__(self, folder):
        self.folder = folder
        self.env = {**os.environ, "OPSIQ_TEST_DIR": str(folder)}

    def argv(self, command, *, options=(), backend=STUB, timings=""):
        return [*entry(backend, timings), "observe", *options, "--", *command]

    def __call__(self, command, *, timeout=60, **kwargs):
        popen = {k: kwargs.pop(k) for k in ("input", "pass_fds", "cwd") if k in kwargs}
        return subprocess.run(self.argv(command, **kwargs), capture_output=True, env=self.env, timeout=timeout, **popen)

    def start(self, command, **kwargs):
        popen = {k: kwargs.pop(k) for k in ("start_new_session",) if k in kwargs}
        return subprocess.Popen(
            self.argv(command, **kwargs), stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env, **popen
        )

    def pid(self, name):
        return int(wait_for(self.folder / name).read_text())


def wait_for(path, seconds=15):
    end = time.monotonic() + seconds
    while not (path.exists() and path.stat().st_size):
        assert time.monotonic() < end, f"{path.name} never appeared"
        time.sleep(0.01)
    return path


def alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return bool(state) and not state.startswith("Z")


def gone(pid, seconds=5):
    end = time.monotonic() + seconds
    while alive(pid):
        if time.monotonic() > end:
            return False
        time.sleep(0.02)
    return True


@pytest.fixture
def cli(tmp_path):
    return Cli(tmp_path)
