"""SR-001 and SR-002 against a real cluster: real kubelet delivery, real identities."""

import json

import pytest

from . import cluster
from .test_capture import log_requests
from .test_deploy import kubectl, observe, write


def crashing(namespace, script):
    return cluster.deployment(namespace, "web", [cluster.container("api", script)])


def reports(output):
    run = cluster.Evidence(output).path
    return {name: (run / name).read_text() for name in ("report.json", "report.md")}


def test_identical_deployments_in_two_namespaces_stay_apart(namespace, output):
    other = f"{namespace}-b"
    cluster.kubectl("create", "namespace", other)
    try:
        if cluster.READONLY:
            cluster.grant(other, namespace)
        # one crashes; the other, of the same name, logs errors and stays up
        broken = crashing(namespace, "echo 'ERROR OwnException: marker-of-the-broken-one'; sleep 2; exit 1")
        noisy = crashing(other, "echo 'ERROR OtherException: marker-of-the-healthy-one'; sleep 3600")
        path = write(output.parent / "d.yaml", broken, noisy)
        result = observe(output, kubectl("apply", "-f", path), options=("--observe-timeout", "60"))
        assert result.returncode == 0, result.stderr
        found = json.loads(reports(output)["report.json"])["findings"]
        assert found and {f["namespace"] for f in found} == {namespace}
        quoted = [line for f in found for e in f["logs"] for line in e["lines"]]
        assert any("marker-of-the-broken-one" in line for line in quoted)
        assert not any("marker-of-the-healthy-one" in line for line in quoted)
        assert "marker-of-the-healthy-one" in cluster.Evidence(output).text()  # it was in scope and collected
    finally:
        cluster.kubectl("delete", "namespace", other, "--wait=false", check=False)


def test_nothing_after_an_oversized_line_reaches_any_output(namespace, output):
    script = ("long=x; i=0; while [ $i -lt 17 ]; do long=$long$long; i=$((i+1)); done; "  # 131072 characters
              "echo \"$long password:\"; echo CANARYe2eoversized; echo a; echo b; echo c; "
              "echo 'ERROR BootException: after the long line'; exit 1")
    path = write(output.parent / "d.yaml", crashing(namespace, script))
    result = observe(output, kubectl("apply", "-f", path), options=("--observe-timeout", "60"))
    assert result.returncode == 0, result.stderr
    found = cluster.Evidence(output)
    assert found.gaps("OversizedLines") and found.gaps("ContextLost")
    assert "after the long line" not in "".join(reports(output).values()) + result.stderr
    assert b"CANARY" not in found.everything() and "CANARY" not in result.stderr
    assert all("CANARY" not in text for text in reports(output).values())


@pytest.mark.parametrize(("flags", "env"), [(("--no-logs",), {}), ((), {"OPSIQ_NO_LOGS": "1"}),
                                           (("--facts-only",), {})])
def test_disabled_logs_are_never_requested(namespace, output, flags, env):
    script = "echo 'ERROR BootException: CANARYe2edisabled'; exit 1"
    path = write(output.parent / "d.yaml", crashing(namespace, script))
    before = log_requests()
    result = observe(output, kubectl("apply", "-f", path), options=("--observe-timeout", "60", *flags), env=env)
    assert log_requests() == before and result.returncode == 0, result.stderr
    found = cluster.Evidence(output)
    assert not found.logs and b"CANARY" not in found.everything() and "CANARY" not in result.stderr
    assert found.of("StateTransition") and json.loads(reports(output)["report.json"])["findings"]
    assert found.manifest["log_completeness"] == "not_collected"
    if "--facts-only" not in flags:
        assert found.gaps("LogsDisabled") and "--no-logs" in reports(output)["report.md"]


@pytest.mark.parametrize("show", [False, True])
def test_logs_are_kept_by_default_and_printed_only_on_request(namespace, output, show):
    script = "echo 'ERROR BootException: CANARYe2edefault'; exit 1"
    path = write(output.parent / "d.yaml", crashing(namespace, script))
    options = ("--observe-timeout", "60", *(["--show-excerpts"] if show else []))
    result = observe(output, kubectl("apply", "-f", path), options=options)
    assert result.returncode == 0, result.stderr
    assert "BootException" in reports(output)["report.md"] and "BootException" in reports(output)["report.json"]
    assert ("BootException" in result.stderr) is show, result.stderr
