"""Health, classification and reports against a real cluster."""

import json
import subprocess

import pytest

from . import cluster
from .test_deploy import HELM3, HELM4, HELMS, SYNTH, helm, kubectl, observe, write

BROKEN = str(cluster.ROOT / "tests/fixtures/manifests/broken-orders.yaml")
TOOLS = ["helm3", "helm4", "kubectl"]


def report(output):
    run = cluster.Evidence(output).path
    assert (run / "report.md").stat().st_mode & 0o777 == 0o600
    return json.loads((run / "report.json").read_text())


def codes(document):
    return {f["code"] for f in document["findings"]}


def app(script="echo 'INFO up'; sleep 3600", *, image=None, init=None, extra=None, pod=None, spec=None, release="app"):
    main = cluster.container("api", script, **(extra or {}))
    if image:
        main["image"] = image
    init_containers = [cluster.container("migrate", init)] if init else []
    body = cluster.deployment("x", "web", [main], init=init_containers, release=release, extra=pod)
    del body["metadata"]["namespace"]
    body["spec"].update(spec or {})
    return body


def command(tool, folder, namespace, body):
    """The same objects, deployed by Helm from a generated chart or by kubectl."""
    if tool == "kubectl":
        return kubectl("apply", "-n", namespace, "-f", write(folder / "app.json", body))
    chart = folder / "chart"
    write(chart / "templates" / "app.yaml", body)
    (chart / "Chart.yaml").write_text("apiVersion: v2\nname: scenario\nversion: 0.1.0\n")
    return helm(namespace, "install", "app", str(chart), binary={"helm3": HELM3, "helm4": HELM4}[tool])


def readonly(folder, namespace):
    """Observer options for a ServiceAccount that may only get, list and watch."""
    cluster.account(namespace)
    path = cluster.kubeconfig_for(folder, {"token": cluster.token(namespace, "observer")})
    return ["--kubeconfig", str(path), "--kube-context", "test"]


NOT_READY = {"readinessProbe": {"exec": {"command": ["false"]}, "periodSeconds": 2, "failureThreshold": 1}}
SCENARIOS = {
    "ImagePull": (dict(image="registry.invalid/synthetic/none:1"), 60),
    "CrashLoop": (dict(script="echo 'ERROR ConfigException: synthetic setting missing'; exit 1"), 60),
    "OOMKilled": (dict(script="x=0123456789; while true; do x=$x$x; done",
                       extra={"resources": {"limits": {"memory": "16Mi"}}}), 60),
    "Unschedulable": (dict(extra={"resources": {"requests": {"cpu": "500"}}}), 60),
    "VolumeMount": (dict(extra={"volumeMounts": [{"name": "cfg", "mountPath": "/cfg"}]},
                         pod={"volumes": [{"name": "cfg", "configMap": {"name": "does-not-exist"}}]}), 60),
    "InitFailure": (dict(init="echo 'ERROR SchemaException: synthetic table missing'; exit 3"), 60),
    "ProbeFailure": (dict(script="echo 'ERROR DependencyException: synthetic backend down'; sleep 3600",
                          extra=NOT_READY), 45),
    "ProgressDeadline": (dict(extra=NOT_READY, spec={"progressDeadlineSeconds": 15}), 60),
}


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("expected", list(SCENARIOS))
def test_each_failure_type_is_classified(namespace, output, tool, expected):
    shape, limit = SCENARIOS[expected]
    folder = output.parent
    options = ["--observe-timeout", str(limit)]
    options += readonly(folder, namespace)  # every scenario runs under a read-only Role
    result = observe(output, command(tool, folder, namespace, app(**shape)), options=options)
    assert result.returncode == 0, result.stderr
    document = report(output)
    assert document["health"] == "unhealthy", (document["workloads"], result.stderr)
    assert expected in codes(document), (codes(document), result.stderr)
    assert "forbidden" not in document["notes"]
    finding = next(f for f in document["findings"] if f["code"] == expected)
    assert finding["name"] == "web" and finding["first_at"] and finding["facts"] and finding["inference"]
    assert finding["run_confidence"] in ("matched", "probable") and finding["causal"] is None
    assert "possible cause:" in result.stderr


@pytest.mark.parametrize("tool", TOOLS)
def test_healthy_control_has_no_finding_and_finishes_promptly(namespace, output, tool):
    folder = output.parent
    options = ["--fail-on-unhealthy", *readonly(folder, namespace)]
    result = observe(output, command(tool, folder, namespace, app()), options=options)
    assert result.returncode == 0, result.stderr
    document = report(output)
    assert document["health"] == "healthy" and document["findings"] == [], result.stderr
    assert result.seconds < 45, result.seconds


@pytest.mark.parametrize("flag", [True, False])
def test_the_gate_changes_only_a_successful_unhealthy_exit(namespace, output, flag):
    options = ["--fail-on-unhealthy"] if flag else []
    result = observe(output, kubectl("apply", "-n", namespace, "-f", BROKEN), options=options)
    assert result.returncode == (3 if flag else 0), result.stderr


def test_the_gate_keeps_a_failed_commands_own_status(namespace, output):
    run = helm(namespace, "install", "app", SYNTH, "--set", "mode=crash", "--wait", "--timeout", "30s")
    result = observe(output, run, options=["--fail-on-unhealthy"])
    assert result.returncode == 1, result.stderr
    assert report(output)["health"] == "unhealthy"


def test_broken_rollout_while_old_pods_keep_serving(namespace, output):
    folder = output.parent
    old = write(folder / "v1.json", app())
    cluster.kubectl("apply", "-n", namespace, "-f", old)
    cluster.kubectl("rollout", "status", "-n", namespace, "deployment/web", "--timeout=60s")
    broken = write(folder / "v2.json", app("echo 'ERROR BootException: synthetic'; exit 1"))
    result = observe(output, kubectl("apply", "-n", namespace, "-f", broken), options=["--fail-on-unhealthy"])
    assert result.returncode == 3, result.stderr
    document = report(output)
    assert document["health"] == "unhealthy" and "CrashLoop" in codes(document)
    assert "BootException" in json.dumps(document["findings"])


def test_unchanged_reapply_is_healthy(namespace, output):
    run = kubectl("apply", "-n", namespace, "-f", write(output.parent / "v1.json", app()))
    subprocess.run(run, check=True, capture_output=True)
    cluster.kubectl("rollout", "status", "-n", namespace, "deployment/web", "--timeout=60s")
    result = observe(output, run)
    assert report(output)["health"] == "healthy", result.stderr
    assert result.seconds < 30, result.seconds


def test_report_does_not_leak_or_render_untrusted_text(namespace, output):
    hostile = ("echo 'ERROR BootException: password=CANARY-report-1 ![x](http://evil.invalid/a) ``` ##vso[x]';"
               " exit 1")
    result = observe(output, kubectl("apply", "-n", namespace, "-f", write(output.parent / "a.json", app(hostile))))
    run = cluster.Evidence(output).path
    text = (run / "report.md").read_text()
    assert b"CANARY-report-1" not in cluster.Evidence(output).everything()
    assert "CANARY-report-1" not in result.stderr and "##vso[" not in text + result.stderr
    assert all(line.startswith("    ") for line in text.splitlines() if "evil.invalid" in line), text


def test_facts_only_report_has_no_application_text(namespace, output):
    run = kubectl("apply", "-n", namespace, "-f", BROKEN)
    observe(output, run, options=["--facts-only"])
    document = report(output)
    assert document["health"] == "unhealthy" and "CrashLoop" in codes(document)
    assert "InvalidOperationException" not in json.dumps(document)
    assert all(not f["logs"] and not f["messages"] for f in document["findings"])


# ------------------------------------------------------------------ the three accepted demonstration cases
@pytest.mark.parametrize("version", ["helm3", "helm4"])
def test_accepted_case_successful_deployment(namespace, output, version):
    binary, _ = HELMS[version]
    run = helm(namespace, "upgrade", "--install", "shop", SYNTH, "--reset-values", "--wait", "--timeout", "90s",
               binary=binary)
    result = observe(output, run)
    assert result.returncode == 0, result.stderr
    document = report(output)
    assert [(w["name"], w["attribution"]) for w in document["workloads"]] == [("shop-api", "matched")]
    assert document["health"] == "healthy" and not document["findings"]


@pytest.mark.parametrize("version", ["helm3", "helm4"])
def test_accepted_case_failed_upgrade_rolled_back(namespace, output, version):
    binary, flag = HELMS[version]
    subprocess.run(helm(namespace, "install", "shop", SYNTH, "--wait", "--timeout", "90s", binary=binary),
                   check=True, capture_output=True)
    run = helm(namespace, "upgrade", "shop", SYNTH, "--set", "mode=dbauth", flag, "--timeout", "40s", binary=binary)
    result = observe(output, run)
    assert result.returncode == 1, result.stderr
    document = report(output)
    workload = document["workloads"][0]
    assert workload["rolled_back"] and workload["attempted"] == {"health": "unhealthy", "reason": "ProbeFailure"}
    assert workload["current"]["health"] == "healthy", workload
    finding = next(f for f in document["findings"] if f["code"] == "ProbeFailure")
    assert finding["causal"] == "probable"
    assert any("SqlException" in line for x in finding["logs"] for line in x["lines"])
    everything = cluster.Evidence(output).everything()
    assert b"FAKE-Pa55w0rd" not in everything and b"##vso[" not in everything


def test_accepted_case_apply_succeeds_and_the_application_fails(namespace, output):
    result = observe(output, kubectl("apply", "-n", namespace, "-f", BROKEN))
    assert result.returncode == 0, result.stderr
    document = report(output)
    assert document["health"] == "unhealthy" and "CrashLoop" in codes(document)
    assert "InvalidOperationException" in json.dumps(document["findings"])
