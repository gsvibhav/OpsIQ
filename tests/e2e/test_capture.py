"""Log, state and event capture against a real cluster."""

import asyncio
import json
import os
import re
import time
from pathlib import Path

from opsiq.evidence import ContainerRef, ResourceRef, RunStore
from opsiq.k8s.client import Api
from opsiq.k8s.logs import LogCollector

from . import cluster

SYNTH = str(cluster.ROOT / "tests/fixtures/charts/synthapp")
HELM = os.environ.get("OPSIQ_HELM", str(cluster.ROOT / ".dev/tools/helm3/darwin-arm64/helm"))


def messages(found, key):
    return [t.split(" ", 1)[1] for t in found.logs[key]]


def log_requests():
    """How many pods/log requests the API server has ever served."""
    total = 0.0
    for line in cluster.kubectl("get", "--raw", "/metrics").splitlines():
        if line.startswith("apiserver_request_total{") and 'subresource="log"' in line:
            total += float(line.rsplit(" ", 1)[1])
    return total


def test_helm_rollback_keeps_logs_of_deleted_pods(namespace, output):
    install = [HELM, "--kube-context", cluster.CONTEXT, "install", "app", SYNTH, "-n", namespace,
               "--set", "mode=dbauth,replicas=2,sidecar=true", "--atomic", "--timeout", "30s"]
    result = cluster.observe(namespace, output, install)
    assert result.returncode == 1, result.stderr
    found = cluster.Evidence(output)
    pods = {p for p, *_ in found.logs}
    assert len(pods) == 2 and {c for _, c, *_ in found.logs} == {"api", "proxy"}
    assert found.text("api").count("SqlException: Login failed") >= 2
    assert "INFO sidecar heartbeat" in found.text("proxy")
    assert b"FAKE-Pa55w0rd" not in found.everything() and "Password=[REDACTED]" in found.text("api")
    assert "##vso[" not in found.text()
    assert found.of("KubeEvent") and found.of("StateTransition")
    assert all(re.match(r"\d{4}-\d\d-\d\dT", line) for lines in found.logs.values() for line in lines)


def test_init_container_failure_and_every_restart(namespace, output):
    init = cluster.container("migrate", 'echo "ERROR SchemaError: synthetic table missing"; exit 3')
    main = cluster.container("api", "sleep 3600")
    cluster_objects = cluster.deployment(namespace, "init", [main], init=[init])
    path = output.parent / "d.json"
    path.write_text(json.dumps(cluster_objects))
    result = cluster.observe(namespace, output, cluster.shell(f"KUBECTL apply -f {path}; sleep 35; exit 1"))
    assert result.returncode == 1, result.stderr
    found = cluster.Evidence(output)
    instances = sorted({(r, prev) for _, c, r, prev in found.logs if c == "migrate"})
    print("\ninit instances captured (restart, via previous):", instances)
    assert {r for r, _ in instances} >= {0, 1, 2}
    assert all("SchemaError" in "".join(v) for k, v in found.logs.items() if k[1] == "migrate")
    assert any(t["exit_code"] == 3 and t["container"]["init"] for t in found.of("StateTransition"))


def test_every_instance_of_a_crashing_container(namespace, output):
    crash = 'echo "INFO boot"; sleep 1; echo "FATAL ConfigError: synthetic"; exit 1'
    path = output.parent / "d.json"
    path.write_text(json.dumps(
        cluster.deployment(namespace, "crash", [cluster.container("api", crash)])))
    cluster.observe(namespace, output, cluster.shell(f"KUBECTL apply -f {path}; sleep 50; exit 1"))
    found = cluster.Evidence(output)
    instances = sorted({r for _, c, r, _ in found.logs})
    print("\ninstances captured:", instances, "gaps:", [(g["reason"], g["count"]) for g in found.gaps(source="logs")])
    assert instances[:3] == [0, 1, 2]
    for key, lines in found.logs.items():
        assert any("ConfigError" in line for line in lines), key


def test_multiple_replicas_and_containers_stream_concurrently(namespace, output):
    say = 'i=0; while true; do i=$((i+1)); echo "INFO line $i"; sleep 1; done'
    path = output.parent / "d.json"
    path.write_text(json.dumps(cluster.deployment(
        namespace, "many", [cluster.container(n, say) for n in ("a", "b", "c")], replicas=4)))
    cluster.observe(namespace, output, cluster.shell(
        f"KUBECTL apply -f {path}; KUBECTL -n {namespace} rollout status deploy/many; sleep 8"),
        options=["--observe-timeout", "15"])
    found = cluster.Evidence(output)
    assert len(found.logs) == 12
    for key, lines in found.logs.items():
        numbers = [int(x.rsplit(" ", 1)[1]) for x in lines]
        assert numbers == list(range(1, numbers[-1] + 1)) and numbers[-1] >= 5, key


def test_facts_only_makes_no_log_request(namespace, output):
    path = output.parent / "d.json"
    path.write_text(json.dumps(cluster.deployment(
        namespace, "f", [cluster.container("api", 'echo "CANARY-LOG-LINE"; exit 1')])))
    before = log_requests()
    cluster.observe(namespace, output, cluster.shell(f"KUBECTL apply -f {path}; sleep 20; exit 1"),
                    options=["--facts-only"])
    after = log_requests()
    found = cluster.Evidence(output)
    assert after == before, f"{after - before} log requests reached the API server"
    assert not found.logs and b"CANARY" not in found.everything()
    assert found.of("KubeEvent") and all(e["message"] is None for e in found.of("KubeEvent"))
    assert found.of("StateTransition") and found.manifest["log_completeness"] == "not_collected"


def test_secret_configmap_and_env_values_never_appear(namespace, output):
    cluster.apply(
        {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "s", "namespace": namespace},
         "stringData": {"k": "CANARY-SECRET-VALUE"}},
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c", "namespace": namespace},
         "data": {"k": "CANARY-CONFIGMAP-VALUE"}},
    )
    app = cluster.container("api", "echo started; sleep 3600", env=[
        {"name": "PLAIN", "value": "CANARY-ENV-VALUE"},
        {"name": "S", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}},
        {"name": "C", "valueFrom": {"configMapKeyRef": {"name": "c", "key": "k"}}},
    ])
    objects = cluster.deployment(namespace, "canary", [app])
    objects["metadata"]["annotations"] = {"note": "CANARY-ANNOTATION"}
    path = output.parent / "d.json"
    path.write_text(json.dumps(objects))
    result = cluster.observe(namespace, output, cluster.shell(f"KUBECTL apply -f {path}; sleep 8"),
                             options=["--observe-timeout", "10"])
    found = cluster.Evidence(output)
    assert "started" in found.text()
    assert b"CANARY" not in found.everything() and "CANARY" not in result.stderr + result.stdout


def test_nothing_unrelated_in_the_namespace_is_collected(namespace, output):
    other = cluster.deployment(namespace, "neighbour", [cluster.container("x", "echo CANARY-NEIGHBOUR; exit 1")],
                               release="other")
    path = output.parent / "d.json"
    path.write_text(json.dumps(other))
    cluster.observe(namespace, output, cluster.shell(f"KUBECTL apply -f {path}; sleep 15; exit 1"))
    found = cluster.Evidence(output)
    assert not found.records and not found.logs
    assert Path(found.path).stat().st_mode & 0o077 == 0


def test_native_sidecar_is_collected_with_the_app(namespace, output):
    beat = 'while true; do echo "INFO sidecar beat"; sleep 1; done'
    sidecar = cluster.container("proxy", beat, restartPolicy="Always")
    path = output.parent / "d.json"
    path.write_text(json.dumps(cluster.deployment(
        namespace, "n", [cluster.container("api", "echo INFO app-up; sleep 3600")], init=[sidecar])))
    cluster.observe(namespace, output, cluster.shell(f"KUBECTL apply -f {path}; sleep 12"),
                    options=["--observe-timeout", "10"])
    found = cluster.Evidence(output)
    assert "INFO sidecar beat" in found.text("proxy") and "INFO app-up" in found.text("api")


def test_previous_log_read_from_the_real_api(namespace, output):
    """A restart the live stream missed: only the previous-instance request can recover it."""
    cluster.apply(cluster.deployment(namespace, "p", [cluster.container(
        "api", 'echo "FATAL dying password=CANARYPREVIOUS1"; exit 1')]))
    for _ in range(90):
        pods = json.loads(cluster.kubectl("-n", namespace, "get", "pods", "-o", "json"))["items"]
        status = (pods[0]["status"].get("containerStatuses") or [{}])[0] if pods else {}
        if status.get("restartCount", 0) >= 1 and "waiting" in status.get("state", {}):
            break
        time.sleep(1)
    restarts = status["restartCount"]
    store = RunStore.create(output)

    async def main():
        api = Api(*cluster.observer_api())
        await api.connect()
        logs = LogCollector(api, store, lambda: "2030-01-01T00:00:00Z")
        pod = ResourceRef("Pod", namespace, pods[0]["metadata"]["name"], pods[0]["metadata"]["uid"])
        for count in (restarts - 1, restarts):
            logs.container(ContainerRef(pod, "api", count), has_log=False, running=False, failing=True,
                           preexisting=True, born=True)
        await asyncio.sleep(5)
        await logs.close()
        await api.close()

    asyncio.run(main())
    store.close()
    found = cluster.Evidence(output)
    assert [key[2:] for key in found.logs] == [(restarts - 1, True)], found.manifest["gaps"]
    assert "FATAL dying password=[REDACTED]" in found.text() and b"CANARY" not in found.everything()


def test_a_quiet_application_is_not_reported_as_a_collection_problem(namespace, output):
    path = output.parent / "d.json"
    path.write_text(json.dumps(cluster.deployment(namespace, "q", [cluster.container("api", "sleep 3600")])))
    result = cluster.observe(namespace, output, cluster.shell(f"KUBECTL apply -f {path}; sleep 30"),
                             options=["--observe-timeout", "10"])
    found = cluster.Evidence(output)
    assert not found.logs
    assert [g["reason"] for g in found.gaps(source="logs")] == ["ObservationEnded"], found.manifest["gaps"]
    assert "unknown whether" not in result.stderr and "logs have gaps" not in result.stderr
