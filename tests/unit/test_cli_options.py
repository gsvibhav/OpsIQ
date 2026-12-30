"""What is collected and printed by default, and how flags and the environment combine."""

import pytest
from click.testing import CliRunner

from opsiq.cli import main as cli
from opsiq.observer.protocol import ObservationSpec
from opsiq.runner import Options, Result

COMMANDS = [["helm", "upgrade", "--install", "web", "./chart"], ["kubectl", "apply", "-f", "app.yaml"]]


def parse(monkeypatch, *flags, env=None, command=COMMANDS[0]):
    seen = {}

    def fake(argv, options):
        seen.update(argv=list(argv), options=options)
        return Result(0)

    monkeypatch.setattr(cli, "run", fake)
    for name in ("OPSIQ_NO_LOGS", "OPSIQ_SHOW_EXCERPTS", "OPSIQ_INCLUDE_LOGS"):
        monkeypatch.delenv(name, raising=False)
    result = CliRunner().invoke(cli.cli, ["observe", *flags, "--", *command], env=env,
                                obj={"backend": "x", "timings": None})
    return result, seen


@pytest.mark.parametrize("command", COMMANDS)
def test_logs_are_collected_and_excerpts_are_not_printed_by_default(monkeypatch, command):
    result, seen = parse(monkeypatch, command=command)
    assert result.exit_code == 0 and seen["argv"] == command
    options = seen["options"]
    assert options.include_logs and not options.facts_only and not options.show_excerpts
    assert Options().include_logs and ObservationSpec(("x",)).include_logs
    assert not Options().show_excerpts and not ObservationSpec(("x",)).show_excerpts


@pytest.mark.parametrize(("flags", "value", "collected"), [
    ((), None, True), ((), "", True), ((), "0", True), ((), "false", True),
    ((), "1", False), ((), "true", False),
    (("--no-logs",), None, False), (("--no-logs",), "0", False), (("--no-logs",), "1", False),
])
def test_either_the_flag_or_the_variable_disables_logs(monkeypatch, flags, value, collected):
    result, seen = parse(monkeypatch, *flags, env=None if value is None else {"OPSIQ_NO_LOGS": value})
    assert result.exit_code == 0, result.output
    assert seen["options"].include_logs is collected


def test_a_value_that_is_neither_yes_nor_no_runs_nothing(monkeypatch):
    result, seen = parse(monkeypatch, env={"OPSIQ_NO_LOGS": "disable"})
    assert result.exit_code == 2 and not seen


def test_facts_only_and_excerpts(monkeypatch):
    assert parse(monkeypatch, "--facts-only")[1]["options"].facts_only
    assert parse(monkeypatch, "--show-excerpts")[1]["options"].show_excerpts
    assert parse(monkeypatch, env={"OPSIQ_SHOW_EXCERPTS": "1"})[1]["options"].show_excerpts


def test_the_old_opt_in_flag_is_gone(monkeypatch):
    result, seen = parse(monkeypatch, "--include-logs")
    assert result.exit_code == 2 and not seen
    assert parse(monkeypatch, env={"OPSIQ_INCLUDE_LOGS": "0"})[1]["options"].include_logs
