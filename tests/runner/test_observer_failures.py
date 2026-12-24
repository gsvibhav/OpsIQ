import os
import signal
import sys
import time

import pytest

from .conftest import fake, gone, wait_for

# records the moment the command started, then exits 4
STAMP = "import os,sys,time; open(os.environ['OPSIQ_TEST_DIR']+'/started','w').write(repr(time.time())); sys.exit(4)"
CASES = {
    "StartRaises": b"failed during start-up (RuntimeError)",
    "StartBlocks": b"not ready within the start-up limit",
    "StartAwaits": b"not ready within the start-up limit",
    "CrashOnStart": b"failed during start-up",
    "CrashMidway": b"stopped unexpectedly",
    "FinishRaises": b"observer failed (RuntimeError)",
    "FinishBlocks": b"stopped responding",
    "DoesNotExist": b"failed during start-up (AttributeError)",
}


@pytest.mark.parametrize("backend", CASES)
def test_failures_do_not_change_the_command(cli, tmp_path, backend):
    began = time.time()
    command = [sys.executable, "-c", STAMP]
    if backend == "CrashMidway":
        command = ["sh", "-c", 'sleep 1; exec "$0" -c "$1"', sys.executable, STAMP]
    result = cli(command, backend=fake(backend))
    total = time.time() - began
    started = float((tmp_path / "started").read_text()) - began
    assert result.returncode == 4, result.stderr
    assert CASES[backend] in result.stderr, result.stderr
    assert b"CANARY" not in result.stderr and b"Traceback" not in result.stderr
    assert started < (5.0 if backend == "CrashMidway" else 4.0)
    assert total < 14
    if (tmp_path / "observer.pid").exists():
        assert gone(int((tmp_path / "observer.pid").read_text()))


def test_stopped_observer_is_terminated(cli, tmp_path):
    proc = cli.start(["sh", "-c", 'while [ ! -e "$OPSIQ_TEST_DIR/go" ]; do sleep 0.05; done; exit 8'],
                     backend=fake("Base"))
    observer = cli.pid("observer.pid")
    os.kill(observer, signal.SIGSTOP)
    began = time.monotonic()
    (tmp_path / "go").write_text("1")
    _, err = proc.communicate(timeout=30)
    assert proc.returncode == 8 and b"stopped responding" in err
    assert time.monotonic() - began < 8 and gone(observer)


def test_externally_killed_observer(cli, tmp_path):
    proc = cli.start(["sh", "-c", 'while [ ! -e "$OPSIQ_TEST_DIR/go" ]; do sleep 0.05; done; exit 8'],
                     backend=fake("Base"))
    observer = cli.pid("observer.pid")
    os.kill(observer, signal.SIGKILL)
    (tmp_path / "go").write_text("1")
    _, err = proc.communicate(timeout=30)
    assert proc.returncode == 8 and b"stopped unexpectedly" in err


def test_live_but_slow_observer_is_stopped_by_the_cap(cli, tmp_path):
    began = time.monotonic()
    result = cli(["sh", "-c", "exit 1"], backend=fake("FinishAwaits"), timings="finish_grace=2.0, failure_drain=0")
    assert result.returncode == 1 and b"exceeded its shutdown limit" in result.stderr
    assert 2 <= time.monotonic() - began < 6 and gone(cli.pid("observer.pid"))


def test_helpers_started_by_the_observer_die_with_it(cli):
    result = cli(["true"], backend=fake("SpawnsChild"))
    assert result.returncode == 0
    assert gone(cli.pid("observer.pid")) and gone(cli.pid("grandchild.pid"))


@pytest.mark.parametrize("backend", ["Base", "SpawnsChild"])
def test_observer_does_not_outlive_a_killed_wrapper(cli, tmp_path, backend):
    proc = cli.start(["sh", "-c", 'echo $$ > "$OPSIQ_TEST_DIR/command.pid"; exec sleep 30'], backend=fake(backend))
    command, observer = cli.pid("command.pid"), cli.pid("observer.pid")
    proc.kill()
    proc.wait(timeout=10)
    try:
        assert gone(observer, 8)
        if backend == "SpawnsChild":
            assert gone(cli.pid("grandchild.pid"), 8)
    finally:
        os.kill(command, signal.SIGKILL)  # a SIGKILLed wrapper cannot stop its command


def test_observer_is_ready_before_the_command_starts(cli, tmp_path):
    result = cli(["sh", "-c", 'test -s "$OPSIQ_TEST_DIR/observer.pid"'], backend=fake("Base"))
    assert result.returncode == 0
    wait_for(tmp_path / "command_finished")


def test_full_status_pipe_during_a_long_command(cli):
    """Same state as a deployment long enough for heartbeats to fill the pipe."""
    result = cli(["sh", "-c", "sleep 2; exit 0"], backend=fake("Floods"))
    assert result.returncode == 0 and b"workload health: healthy" in result.stderr, result.stderr
