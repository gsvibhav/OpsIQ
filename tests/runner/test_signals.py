import os
import pty
import select
import signal
import sys
import time

import pytest

from .conftest import fake, gone, wait_for

PY = sys.executable
# counts signals, then exits with 40 + count shortly after the first one
COUNTER = """
import os, signal, sys, time, pathlib
seen = []
for s in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
    signal.signal(s, lambda n, f: seen.append(n))
pathlib.Path(os.environ["OPSIQ_TEST_DIR"], "ready").write_text("1")
while not seen: time.sleep(0.01)
time.sleep(0.5)
pathlib.Path(os.environ["OPSIQ_TEST_DIR"], "count").write_text(str(len(seen)))
sys.exit(40 + len(seen))
"""
SIGNALS = [signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT]


@pytest.mark.parametrize("sig", SIGNALS)
def test_signal_to_wrapper_is_forwarded_once_and_exit_code_kept(cli, tmp_path, sig):
    proc = cli.start([PY, "-c", COUNTER], start_new_session=True)
    wait_for(tmp_path / "ready")
    proc.send_signal(sig)
    proc.communicate(timeout=30)
    assert proc.returncode == 41


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGKILL])
def test_wrapper_dies_by_the_same_signal_as_the_command(cli, sig):
    proc = cli.start(["sh", "-c", f"kill -{int(sig)} $$"])
    proc.communicate(timeout=30)
    assert proc.returncode == -sig


def test_group_signal_without_a_terminal_is_delivered_twice(cli, tmp_path):
    """Known limitation: with no terminal we cannot tell a group signal from a single one."""
    proc = cli.start([PY, "-c", COUNTER], start_new_session=True)
    wait_for(tmp_path / "ready")
    os.killpg(proc.pid, signal.SIGINT)
    proc.communicate(timeout=30)
    assert proc.returncode in (41, 42)  # the two can coalesce


def test_ctrl_c_in_a_terminal_reaches_the_command_once(cli, tmp_path):
    argv = cli.argv([PY, "-c", COUNTER])
    pid, master = pty.fork()
    if pid == 0:
        os.execve(argv[0], argv, cli.env)
    wait_for(tmp_path / "ready")
    os.write(master, b"\x03")
    end = time.monotonic() + 20
    while time.monotonic() < end:
        if select.select([master], [], [], 0.05)[0]:
            try:
                if not os.read(master, 4096):
                    break
            except OSError:
                break
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 41


def test_interactive_input_reaches_the_command(cli):
    """The command keeps the controlling terminal, e.g. for a password prompt."""
    argv = cli.argv(["sh", "-c", 'printf "PROMPT:" > /dev/tty; read x < /dev/tty; echo "got=$x" > /dev/tty; test -t 0'])
    pid, master = pty.fork()
    if pid == 0:
        os.execve(argv[0], argv, cli.env)
    seen, sent, end = b"", False, time.monotonic() + 20
    while time.monotonic() < end:
        if select.select([master], [], [], 0.05)[0]:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            seen += chunk
        if b"PROMPT:" in seen and not sent:
            os.write(master, b"typed-answer\n")
            sent = True
    _, status = os.waitpid(pid, 0)
    assert b"got=typed-answer" in seen and os.waitstatus_to_exitcode(status) == 0


def test_ignored_signal_stays_ignored_for_the_command(cli):
    code = "import signal; print(signal.getsignal(signal.SIGINT) is signal.SIG_IGN)"
    previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        result = cli([PY, "-c", code])
    finally:
        signal.signal(signal.SIGINT, previous)
    assert result.stdout == b"True\n"


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_signal_during_startup_means_the_command_never_runs(cli, tmp_path, sig):
    proc = cli.start(["touch", str(tmp_path / "ran")], backend=fake("StartBlocks"), start_new_session=True)
    observer = cli.pid("observer.pid")
    sent = time.monotonic()
    proc.send_signal(sig)
    _, err = proc.communicate(timeout=30)
    assert proc.returncode == -sig and time.monotonic() - sent < 2
    assert b"the command was not run" in err and not (tmp_path / "ran").exists()
    assert gone(observer)


def test_further_signal_cancels_the_drain(cli, tmp_path):
    proc = cli.start(["sh", "-c", "exit 7"], backend=fake("FinishAwaits"), start_new_session=True)
    wait_for(tmp_path / "command_finished")
    sent = time.monotonic()
    proc.send_signal(signal.SIGINT)
    _, err = proc.communicate(timeout=30)
    assert proc.returncode == 7 and time.monotonic() - sent < 2 and b"cancelled" in err
