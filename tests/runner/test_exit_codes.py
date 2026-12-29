import os
import stat
import subprocess

import pytest

from opsiq.observer.protocol import Health
from opsiq.runner.run import final_exit_code

from .conftest import fake


@pytest.mark.parametrize("code", [0, 1, 2, 3, 126, 127, 130, 255])
def test_command_exit_code_is_preserved(cli, code):
    assert cli(["sh", "-c", f"exit {code}"]).returncode == code


def test_missing_command_is_127(cli):
    result = cli(["no-such-binary-xyz", "--token", "CANARY"])
    assert result.returncode == 127 and b"command not found: no-such-binary-xyz" in result.stderr
    assert b"CANARY" not in result.stderr


@pytest.mark.parametrize("kind", ["not-executable", "directory", "bad-format"])
def test_unrunnable_command_is_126(cli, tmp_path, kind):
    target = tmp_path / "cmd"
    if kind == "directory":
        target.mkdir()
    else:
        target.write_text("no shebang")
        target.chmod(stat.S_IRUSR | (stat.S_IXUSR if kind == "bad-format" else 0))
    result = cli([str(target)])
    assert result.returncode == 126 and b"cannot be executed" in result.stderr


def test_secret_in_command_name_is_redacted(cli):
    result = cli(["./password=CANARY"])
    assert result.returncode == 127 and b"CANARY" not in result.stderr


def test_health_gate_truth_table():
    for code in (0, 1, 2):
        for flag in (False, True):
            for health in Health:
                expected = 3 if (code == 0 and flag and health is Health.UNHEALTHY) else code
                assert final_exit_code(code, flag, health) == expected


@pytest.mark.parametrize(
    "backend,options,command,expected",
    [
        ("Unhealthy", ["--fail-on-unhealthy"], "exit 0", 3),
        ("Unhealthy", [], "exit 0", 0),
        ("Unhealthy", ["--fail-on-unhealthy"], "exit 1", 1),
        ("Healthy", ["--fail-on-unhealthy"], "exit 0", 0),
        ("Base", ["--fail-on-unhealthy"], "exit 0", 0),
        ("FinishRaises", ["--fail-on-unhealthy"], "exit 0", 0),
        ("CrashOnStart", ["--fail-on-unhealthy"], "exit 0", 0),
    ],
)
def test_health_gate_end_to_end(cli, backend, options, command, expected):
    result = cli(["sh", "-c", command], backend=fake(backend), options=options)
    assert result.returncode == expected
    if backend in ("Base", "FinishRaises", "CrashOnStart"):
        assert b"did not apply" in result.stderr


def test_spec_reaches_the_observer_but_not_its_command_line(cli, tmp_path):
    result = cli(
        ["sh", "-c", "ps -o command= -p $(cat \"$OPSIQ_TEST_DIR/observer.pid\")", "--password=CANARY-argv"],
        backend=fake("RecordsSpec"), options=["--facts-only", "--observe-timeout", "7"],
    )
    assert b"opsiq.observer.process" in result.stdout and b"CANARY" not in result.stdout
    spec = (tmp_path / "spec").read_text()
    assert "--password=CANARY-argv" in spec and spec.endswith("True, 7.0)")


def test_planted_module_in_working_directory_is_not_imported(cli, tmp_path):
    for name in ("json.py", "asyncio.py"):
        (tmp_path / name).write_text("raise SystemExit('planted module imported')")
    result = cli(["true"], cwd=tmp_path, backend=fake("Healthy"))
    assert result.returncode == 0 and b"workload health: healthy" in result.stderr


@pytest.mark.parametrize("code", [0, 1, 9])
def test_ignored_sigchld_cannot_turn_failure_into_success(cli, code):
    """With SIGCHLD ignored the kernel discards child statuses and Python reports 0.

    Set inside the process because macOS resets the disposition on exec.
    """
    program = cli.argv(["sh", "-c", f"exit {code}"])
    program[2] = "import signal\nsignal.signal(signal.SIGCHLD, signal.SIG_IGN)\n" + program[2]
    assert subprocess.run(program, env=cli.env, capture_output=True, timeout=20).returncode == code


@pytest.mark.parametrize("backend", ["RecordsSpec", "StartBlocks"])
def test_very_large_argument_list(cli, backend):
    big = ["x" * 60_000] * 4 + [os.fsdecode(b"\xff")]
    result = cli(["sh", "-c", 'echo "$#"; exit 4', "sh", *big], backend=fake(backend))
    assert result.returncode == 4 and result.stdout == b"5\n"
    if backend == "RecordsSpec":
        assert b"failed" not in result.stderr
