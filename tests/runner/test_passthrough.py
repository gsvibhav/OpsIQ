import json
import os
import subprocess
import sys

import pytest

PY = sys.executable
DUMP_ARGS = "import json,os,sys; os.write(1, json.dumps([os.fsencode(a).hex() for a in sys.argv[1:]]).encode())"

AWKWARD = [
    "two words", 'double "quoted"', "single 'quoted'", "$(touch pwned)", "`touch pwned`", "a;touch pwned",
    "a|b&c>d<e", "*", "~", "$HOME", "line1\nline2", "", "ünïcode ✓", "--", "--fail-on-unhealthy", "--help",
    "-n", "a=b,c\\d", os.fsdecode(b"not-utf8-\xff\xfe"),
]


def test_arguments_arrive_exactly_and_no_shell_runs(cli, tmp_path):
    result = cli([PY, "-c", DUMP_ARGS, *AWKWARD], cwd=tmp_path)
    assert result.returncode == 0
    assert [bytes.fromhex(a) for a in json.loads(result.stdout)] == [os.fsencode(a) for a in AWKWARD]
    assert not (tmp_path / "pwned").exists()


def test_stdin_stdout_stderr_pass_byte_for_byte(cli):
    data = os.urandom(1_000_000)
    code = "import sys; d=sys.stdin.buffer.read(); sys.stdout.buffer.write(d); sys.stderr.buffer.write(d[::-1])"
    result = cli([PY, "-c", code], input=data)
    assert result.stdout == data  # OpsIQ never writes to stdout
    assert result.stderr.startswith(data[::-1])
    own = result.stderr[len(data) :]
    assert own and all(line.startswith(b"[opsiq] ") for line in own.splitlines())


def test_observer_cannot_consume_stdin(cli, tmp_path):
    from .conftest import fake

    result = cli(["cat"], input=b"deployment manifest", backend=fake("ReadsStdin"))
    assert result.stdout == b"deployment manifest"
    assert (tmp_path / "stdin_bytes").read_text() == "0"


def test_observer_output_never_reaches_the_terminal(cli):
    from .conftest import fake

    result = cli(["echo", "hi"], backend=fake("Noisy"))
    assert result.stdout == b"hi\n" and b"CANARY" not in result.stderr
    assert b"workload health: unknown" in result.stderr and b"failed" not in result.stderr


def test_working_directory_and_inherited_descriptors(cli, tmp_path):
    read, write = os.pipe()
    os.write(write, b"from-process-substitution")
    os.close(write)
    try:
        result = cli(["sh", "-c", f"pwd -P; cat /dev/fd/{read}"], cwd=tmp_path, pass_fds=(read,))
    finally:
        os.close(read)
    assert result.stdout.decode() == f"{tmp_path.resolve()}\nfrom-process-substitution"


def test_command_sees_no_extra_descriptors(cli):
    code = "import os\nfor fd in range(3, 64):\n    try: os.fstat(fd); print(fd)\n    except OSError: pass"
    direct = subprocess.run([PY, "-c", code], capture_output=True).stdout
    assert cli([PY, "-c", code]).stdout == direct


@pytest.mark.parametrize("extra", [{}, {"LANG": "C"}, {"LC_ALL": "C"}, {"LC_CTYPE": "POSIX"}, {"LANG": "en_US.UTF-8"}])
def test_environment_is_not_altered_by_the_interpreter(cli, extra):
    base = {"PATH": os.environ["PATH"], **extra}
    direct = subprocess.run(["env"], capture_output=True, env=base).stdout
    cli.env = base
    wrapped = cli(["env"]).stdout

    def names(out):
        # added by the macOS framework-Python launcher; see docs/security.md
        return sorted(x for x in out.splitlines() if not x.startswith(b"__CF_USER_TEXT_ENCODING="))

    assert names(wrapped) == names(direct)


def test_closed_standard_streams(cli):
    argv = cli.argv(["sh", "-c", "exit 5"])
    result = subprocess.run(["sh", "-c", 'exec "$0" "$@" 0<&- 1>&- 2>&-', *argv], env=cli.env, timeout=30)
    assert result.returncode == 5


def test_broken_stderr_does_not_change_the_outcome(cli):
    read, write = os.pipe()
    os.close(read)
    try:
        assert subprocess.run(cli.argv(["sh", "-c", "exit 6"]), env=cli.env, stderr=write, timeout=30).returncode == 6
    finally:
        os.close(write)


@pytest.mark.parametrize(
    "args", [["observe"], ["observe", "--"], ["observe", "echo", "x"], ["observe", "--nope", "--", "true"]]
)
def test_usage_errors_run_nothing(args, cli):
    from .conftest import entry

    result = subprocess.run([*entry(), *args], capture_output=True, env=cli.env)
    assert result.returncode == 2 and result.stdout == b""
