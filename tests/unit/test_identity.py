"""SR-002: a pod is its UID in its namespace, never its name."""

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
    WorkloadStatus,
)
from opsiq.report.build import build_report
from opsiq.security import sanitize_text

from .test_attribution import Engine, Intent, item

AT = "2026-01-01T00:00:{:02d}Z"


class Workload:
    """Deployment "web" with ReplicaSet and pod "web-1-a"; only UIDs and namespace differ."""

    def __init__(self, namespace, tag):
        self.deployment = ResourceRef("Deployment", namespace, "web", f"d-{tag}")
        self.replica_set = ResourceRef("ReplicaSet", namespace, "web-1", f"r-{tag}")
        self.pod = ResourceRef("Pod", namespace, "web-1-a", f"p-{tag}")

    def tree(self):
        yield ResourceChange(self.deployment, "added", AT.format(0))
        yield ResourceChange(self.replica_set, "added", AT.format(0), (self.deployment,))
        yield ResourceChange(self.pod, "added", AT.format(0), (self.replica_set,))
        yield Attribution(self.deployment, Confidence.MATCHED, "TemplateAgrees", AT.format(0), "Manifest", "Agrees")

    def container(self, restarts=0, pod=None):
        return ContainerRef(pod or self.pod, "api", restarts, False, "busybox", (self.replica_set,))

    def crashed(self, restarts=0):
        return StateTransition(self.container(restarts), "terminated", AT.format(9), "Error", 1)

    def log(self, text, restarts=0, pod=None):
        return LogLine(self.container(restarts, pod), sanitize_text(text), AT.format(3))


def analysed(tmp_path, *records):
    run = RunStore.create(tmp_path / "out")
    run.add(DeploymentIntent("kubectl", "apply", ("qa", "uat"), AT.format(0)))
    for record in records:
        assert run.add(record)
    run.close()
    terminal = "\n".join(build_report(run, 1, "unhealthy", (), show_excerpts=True))
    return analyse(run.path).findings, [terminal, (run.path / "report.md").read_text(),
                                        (run.path / "report.json").read_text()]


def quoted(finding):
    return " ".join(line for excerpt in finding.logs for line in excerpt.lines)


def test_identical_names_in_two_namespaces(tmp_path):
    qa, uat = Workload("qa", "q"), Workload("uat", "u")
    findings, outputs = analysed(tmp_path, *qa.tree(), *uat.tree(), qa.crashed(),
                                 qa.log("ERROR OwnException: qa-marker"), uat.log("ERROR OtherException: uat-marker"))
    [finding] = findings
    assert finding.namespace == "qa" and "qa-marker" in quoted(finding)
    assert "qa/web/api" in outputs[0]
    for text in outputs:
        assert "uat-marker" not in text


def test_concurrent_deployments_each_keep_their_own_lines(tmp_path):
    qa, uat = Workload("qa", "q"), Workload("uat", "u")
    findings, _ = analysed(tmp_path, *qa.tree(), *uat.tree(), qa.crashed(), uat.crashed(),
                           qa.log("ERROR AException: qa-marker"), uat.log("ERROR BException: uat-marker"))
    found = {f.namespace: quoted(f) for f in findings}
    assert found == {"qa": "ERROR AException: qa-marker", "uat": "ERROR BException: uat-marker"}


def test_a_recreated_pod_is_another_pod(tmp_path):
    qa = Workload("qa", "q")
    old = ResourceRef("Pod", "qa", "web-1-a", "p-earlier")  # same name, same namespace
    findings, outputs = analysed(tmp_path, *qa.tree(), qa.crashed(), qa.log("ERROR NewException: new-marker"),
                                 qa.log("ERROR OldException: old-marker", pod=old))
    assert "new-marker" in quoted(findings[0]) and findings[0].pod_ids == ["p-q"]
    for text in outputs:
        assert "old-marker" not in text


def sources(finding):
    return [(e.restart_count, e.occurrences, e.lines) for e in finding.logs]


def test_repeated_errors_across_restarts_are_counted_per_instance(tmp_path):
    qa = Workload("qa", "q")
    findings, outputs = analysed(tmp_path, *qa.tree(), qa.crashed(1), qa.log("ERROR AException: 1"),
                                 qa.log("ERROR AException: 2", restarts=1),
                                 qa.log("ERROR AException: 3", restarts=1))
    assert sources(findings[0]) == [(1, 2, ["ERROR AException: 2"]), (0, 1, ["ERROR AException: 1"])]
    assert "instance after 1 restart(s)" in outputs[1] and "restart 1" in outputs[0]


def test_different_errors_across_restarts_and_every_instance_is_heard(tmp_path):
    qa = Workload("qa", "q")
    records = [qa.log(f"ERROR E{i}Exception: from {i}", restarts=i) for i in range(3)]
    records += [qa.log(f"ERROR {w}Error: also 2", restarts=2) for w in ("Aa", "Bb", "Cc")]
    findings, _ = analysed(tmp_path, *qa.tree(), qa.crashed(2), *records)
    assert [e.restart_count for e in findings[0].logs] == [2, 1, 0]  # one each before a second from any


def test_a_stack_trace_is_not_assembled_across_instances(tmp_path):
    qa = Workload("qa", "q")
    findings, _ = analysed(tmp_path, *qa.tree(), qa.crashed(1), qa.log("ERROR AException: boom"),
                           qa.log("    at other.instance(Frame.java:1)", restarts=1),
                           qa.log("ERROR BException: next", restarts=1))
    assert all(len(e.lines) == 1 for e in findings[0].logs)
    assert not any(e.restart_count == 0 and "other.instance" in " ".join(e.lines) for e in findings[0].logs)


def test_events_and_phases_do_not_cross_namespaces(tmp_path):
    qa, uat = Workload("qa", "q"), Workload("uat", "u")
    findings, _ = analysed(
        tmp_path, *qa.tree(), *uat.tree(), qa.crashed(),
        KubeEvent(uat.pod, "BackOff", "Warning", AT.format(5), 3),
        WorkloadStatus(uat.pod, AT.format(6), phase="Failed"))
    by_namespace = {(f.namespace, f.code): f for f in findings}
    assert not any("backed off" in fact for fact in by_namespace[("qa", "ContainerExit")].facts)
    assert ("uat", "PodFailed") in by_namespace  # not swallowed by the pod of the same name in qa


def test_an_unrendered_hook_in_another_namespace_is_not_ours():
    for namespace, expected in (("qa", "probable"), ("uat", "unattributed")):
        engine = Engine(Intent(tool="helm", release="app", release_namespace="qa"))
        hook = item("j", "migrate", release=None, hook=True, labels={"app.kubernetes.io/instance": "app"})
        engine.observe("Job", namespace, hook, False)
        assert engine.verdict("j")[0].value == expected
