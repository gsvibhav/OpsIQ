"""Classification and reports from stored evidence, with no cluster."""

import json

from opsiq.analyze.findings import analyse
from opsiq.evidence import (
    Attribution,
    Confidence,
    ContainerRef,
    DeploymentIntent,
    KubeEvent,
    LogLine,
    ResourceChange,
    ResourceRef,
    RunStore,
    StateTransition,
    WorkloadHealth,
)
from opsiq.report.build import build_report
from opsiq.security import sanitize_text

AT = "2026-01-01T00:00:{:02d}Z"
DEPLOY = ResourceRef("Deployment", "qa", "web", "d")
RS = ResourceRef("ReplicaSet", "qa", "web-1", "r")
POD = ResourceRef("Pod", "qa", "web-1-a", "p")
CONTAINER = ContainerRef(POD, "api", 0, False, "busybox", (RS,))


def store(tmp_path, *records, health="unhealthy", current="unhealthy"):
    run = RunStore.create(tmp_path / "out")
    run.add(DeploymentIntent("kubectl", "apply", ("qa",), AT.format(0)))
    for ref, owners in ((DEPLOY, ()), (RS, (DEPLOY,)), (POD, (RS,))):
        run.add(ResourceChange(ref, "added", AT.format(0), owners))
    run.add(Attribution(DEPLOY, Confidence.MATCHED, "TemplateAgrees", AT.format(0), "Manifest", "Agrees"))
    for record in records:
        run.add(record)
    run.add(WorkloadHealth(DEPLOY, AT.format(59), health, "CrashLoop", current, "CrashLoop", False,
                           Confidence.MATCHED))
    return run


def terminated(code=1, restarts=0, reason="Error", at=5):
    ref = ContainerRef(POD, "api", restarts, False, "busybox", (RS,))
    return StateTransition(ref, "terminated", AT.format(at), reason, code)


def log(text, at=4):
    return LogLine(CONTAINER, sanitize_text(text), AT.format(at))


def codes(run):
    run.close()
    return [f.code for f in analyse(run.path).findings]


def test_crash_keeps_the_error_with_its_stack_and_counts_repeats(tmp_path):
    run = store(tmp_path, terminated(), terminated(restarts=1, at=9),
                log("INFO starting", 1), log("ERROR QueueException: missing 1", 2), log("  at Synthetic.Start()", 3),
                log("ERROR QueueException: missing 2", 6), log("  at Synthetic.Start()", 7))
    run.close()
    [finding] = analyse(run.path).findings
    assert finding.code == "CrashLoop" and finding.run_confidence == "matched" and finding.name == "web"
    [excerpt] = finding.logs
    assert excerpt.occurrences == 2 and excerpt.lines[1] == "  at Synthetic.Start()"


def test_oom_replaces_the_restart_finding(tmp_path):
    run = store(tmp_path, terminated(137, 0, "OOMKilled"), terminated(137, 1, "OOMKilled", 8))
    assert codes(run) == ["OOMKilled"]


def test_a_container_stopped_with_its_pod_did_not_fail(tmp_path):
    run = store(tmp_path, KubeEvent(POD, "Killing", "Normal", AT.format(3)), terminated(137))
    assert codes(run) == []


def test_healthy_end_drops_start_up_noise_but_keeps_restarts(tmp_path):
    probe = KubeEvent(POD, "Unhealthy", "Warning", AT.format(2), 2, sanitize_text("Readiness probe failed: 503"))
    run = store(tmp_path, probe, terminated(), health="healthy", current="healthy")
    run.close()
    [finding] = analyse(run.path).findings
    assert finding.code == "ContainerExit" and finding.title.endswith("(recovered)")


def test_report_keeps_untrusted_text_in_code_blocks(tmp_path):
    hostile = "ERROR boom ![x](http://evil.invalid/x) <script>"
    probe = KubeEvent(POD, "Unhealthy", "Warning", AT.format(2), 3, sanitize_text("Liveness probe failed: " + hostile))
    run = store(tmp_path, probe, terminated(), log(hostile), log("password=CANARYreport1"))
    run.close()
    terminal = build_report(run, 0, "unhealthy", ())
    text = (run.path / "report.md").read_text()
    assert all(line.startswith("    ") for line in text.splitlines() if "evil.invalid" in line)
    document = json.loads((run.path / "report.json").read_text())
    assert document["command"]["exit_code"] == 0 and document["health"] == "unhealthy"
    assert "CANARY" not in text + json.dumps(document) + "".join(terminal)
    assert "liveness probe failed 3 times" in json.dumps(document)
    assert any(line.startswith("possible cause:") for line in terminal)
