"""Reports may only be made from sanitised evidence."""

import ast
import json
from pathlib import Path

import pytest

from opsiq.evidence import KubeEvent, LogLine, RunStore
from opsiq.report.build import SHARING_WARNING, build_report
from opsiq.security import sanitize_text

from .test_findings import AT, CONTAINER, POD, log, store, terminated

SRC = Path(__file__).parents[2] / "src" / "opsiq"


def imports(path):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            yield from (a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            yield "." * node.level + (node.module or "")


def test_report_code_can_reach_only_the_stored_evidence():
    for path in [*SRC.glob("report/*.py"), *SRC.glob("analyze/*.py")]:
        for name in imports(path):
            assert not any(part in name for part in ("observer", "k8s", "adapters", "runner", "kubernetes")), path
        assert "environ" not in path.read_text(encoding="utf-8"), path


def test_only_the_report_package_writes_derived_files():
    """``write_report`` takes plain text, so who may call it is part of the redaction boundary."""
    callers = {path.relative_to(SRC).parts[0] for path in SRC.rglob("*.py")
               for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
               if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "write_report"}
    assert callers == {"report"}


def test_raw_text_cannot_enter_the_evidence():
    with pytest.raises(TypeError):
        LogLine(CONTAINER, "password=hunter2", AT.format(1))
    with pytest.raises(TypeError):
        KubeEvent(POD, "Unhealthy", "Warning", AT.format(1), 1, "password=hunter2")


def outputs(run, show_excerpts=True):
    """With excerpts shown, the terminal is at its most revealing."""
    run.close()
    terminal = "\n".join(build_report(run, 1, "unhealthy", (), show_excerpts))
    return terminal, (run.path / "report.md").read_text(), (run.path / "report.json").read_text()


def seeded():
    message = sanitize_text("Readiness probe failed: token=CANARY-event-token")
    return (terminated(), log("ERROR BootException: password=CANARY-log-password"),
            KubeEvent(POD, "Unhealthy", "Warning", AT.format(2), 3, message))


def test_no_seeded_secret_reaches_any_report_format(tmp_path):
    run = store(tmp_path, *seeded())
    for text in outputs(run):
        assert "CANARY" not in text and "REDACTED" in text


def test_the_terminal_quotes_no_application_text_unless_asked(tmp_path):
    terminal, markdown, document = outputs(store(tmp_path, *seeded()), show_excerpts=False)
    assert "BootException" not in terminal and "Readiness probe" not in terminal and "see report.md" in terminal
    for text in (markdown, document):  # retained in the private files
        assert "BootException" in text and "Readiness probe failed" in text


def test_probe_output_is_application_text_and_other_cluster_messages_are_not(tmp_path):
    probe = KubeEvent(POD, "Unhealthy", "Warning", AT.format(2), 3, sanitize_text("Readiness probe failed: app-said"))
    mount = KubeEvent(POD, "FailedMount", "Warning", AT.format(2), 3, sanitize_text("claim data not found"))
    hidden = outputs(store(tmp_path / "a", probe, mount), show_excerpts=False)[0]
    assert "app-said" not in hidden and "claim data not found" in hidden
    assert "app-said" in outputs(store(tmp_path / "b", probe, mount))[0]


def test_a_report_with_application_text_says_so(tmp_path):
    _, markdown, _ = outputs(store(tmp_path, *seeded()))
    assert SHARING_WARNING in markdown


def test_facts_only_reports_hold_no_application_or_cluster_text(tmp_path):
    run = RunStore.create(tmp_path / "facts", facts_only=True)
    for record in (terminated(), log("ERROR BootException: synthetic"), seeded()[2]):
        run.add(record)
    terminal, markdown, document = outputs(run)
    for text in (terminal, markdown, document):
        assert "BootException" not in text and "Readiness probe failed" not in text
    assert SHARING_WARNING not in markdown and "facts-only" in markdown
    assert all(not f["logs"] and not f["messages"] for f in json.loads(document)["findings"])
    assert json.loads(document)["findings"]
