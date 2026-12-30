"""API server restarts, forced deletion, cancellation and observer failure."""

import json
import os
import signal
import subprocess
import time

from . import cluster

TICK = 'i=0; while true; do i=$((i+1)); echo "INFO password=CANARYTICK$i tick $i"; sleep 1; done'


def ticker(namespace, output, replicas=1):
    path = output.parent / "d.json"
    path.write_text(json.dumps(cluster.deployment(
        namespace, "t", [cluster.container("c", TICK)], replicas=replicas)))
    return f"KUBECTL apply -f {path}; KUBECTL -n {namespace} rollout status deploy/t"


def restart_apiserver():
    """Kill the API server, then restart the kubelet so that it brings it back at once.

    The kubelet delays each further restart of a killed container by longer (up to
    minutes), which made this test depend on what had run before it.
    """
    node("docker kill $(docker ps -qf name=k8s_kube-apiserver) && sudo systemctl restart kubelet")


def until(condition, seconds, what):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, f"timed out waiting for {what}"
        time.sleep(1)


def api_ready():
    command = ["kubectl", "--context", cluster.CONTEXT, "get", "--raw", "/readyz", "--request-timeout=3s"]
    return subprocess.run(command, capture_output=True).returncode == 0


def node(script):
    subprocess.run(["minikube", "ssh", "-p", cluster.CONTEXT, "--", script], check=True, capture_output=True)


def observer_of(parent):
    for _ in range(100):
        table = subprocess.run(["ps", "ax", "-o", "pid=,ppid=,command="], capture_output=True, text=True).stdout
        for line in table.splitlines():
            pid, ppid, command = line.split(None, 2)
            if int(ppid) == parent and "observer.process" in command:
                return int(pid)
        time.sleep(0.05)
    raise AssertionError("no observer process")


def exists(pid):
    state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return bool(state) and not state.startswith("Z")


def test_logs_and_watches_survive_an_api_server_restart(namespace, output):
    recovered = output.parent / "recovered"  # the command ends a while after the API server is back
    wait = f"while [ ! -f '{recovered}' ]; do sleep 1; done; sleep 25; exit 1"
    start = cluster.command(namespace, output, cluster.shell(ticker(namespace, output) + "; " + wait))
    process = subprocess.Popen(start, env=cluster.environment(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True)
    def delivering():
        return any("tick 5" in path.read_text() for path in output.glob("run-*/logs/*.jsonl"))

    try:
        until(delivering, 90, "the log stream")  # an interruption can only be seen in an open stream
        restart_apiserver()
        time.sleep(3)
        until(api_ready, 180, "the API server")
    finally:
        recovered.touch()
    _, stderr = process.communicate(timeout=200)
    assert process.returncode == 1, stderr
    found = cluster.Evidence(output)
    ticks = [int(t.rsplit(" ", 1)[1]) for t in found.text("c").splitlines()]
    gaps = [(g["source"], g["reason"], g["started"], g["ended"]) for g in found.manifest["gaps"]]
    print(f"\nticks 1..{ticks[-1]}, missing {len(set(range(1, ticks[-1] + 1)) - set(ticks))}, gaps:", *gaps, sep="\n  ")
    assert ticks == sorted(set(ticks)), "duplicates or reordering"
    assert b"CANARY" not in found.everything(), "a secret survived the reconnect"
    assert ticks[-1] > 40, "the stream did not resume"
    for source in ("logs", "watch"):
        closed = [g for g in found.gaps("ConnectionLost", source) if g["ended"]]
        assert closed, f"no closed {source} gap"


def test_longer_api_server_outage(namespace, output):
    manifest = "/etc/kubernetes/manifests/kube-apiserver.yaml"
    start = cluster.command(namespace, output, cluster.shell(ticker(namespace, output) + "; sleep 110; exit 1"))
    process = subprocess.Popen(start, env=cluster.environment(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True)
    time.sleep(15)
    node(f"sudo mv {manifest} /var/tmp/apiserver.yaml")
    try:
        time.sleep(40)
    finally:
        node(f"sudo mv /var/tmp/apiserver.yaml {manifest}")
    _, stderr = process.communicate(timeout=250)
    assert process.returncode == 1, stderr
    found = cluster.Evidence(output)
    ticks = [int(t.rsplit(" ", 1)[1]) for t in found.text("c").splitlines()]
    closed = [g for g in found.gaps("ConnectionLost") if g["ended"]]
    print(f"\n40s outage: ticks 1..{ticks[-1]}, missing {len(set(range(1, ticks[-1] + 1)) - set(ticks))}, "
          f"closed gaps {len(closed)}, all gaps {sorted({(g['source'], g['reason']) for g in found.manifest['gaps']})}")
    assert ticks == sorted(set(ticks)) and ticks[-1] > 80
    assert b"CANARY" not in found.everything(), "a secret survived the reconnect"
    assert {g["source"] for g in closed} >= {"logs", "watch"}


def test_forced_pod_deletion_keeps_what_was_read(namespace, output):
    script = (ticker(namespace, output) + f"; sleep 6; KUBECTL -n {namespace} delete pod -l name=t "
              "--grace-period=0 --force; sleep 8; exit 1")
    cluster.observe(namespace, output, cluster.shell(script))
    found = cluster.Evidence(output)
    assert len({p for p, *_ in found.logs}) == 2
    first = min(found.logs.items(), key=lambda kv: kv[1][0])[1]
    assert first[0].endswith("tick 1") and len(first) >= 4
    print("\ngaps:", [(g["source"], g["reason"], g["count"]) for g in found.manifest["gaps"]])
    assert found.gaps("PodDeleted", "logs"), "an incomplete log was not marked"


def cancel(namespace, output, signum, *, group):
    start = cluster.command(namespace, output, cluster.shell(ticker(namespace, output) + "; exec sleep 100"))
    process = subprocess.Popen(start, env=cluster.environment(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, start_new_session=True)
    observer = observer_of(process.pid)
    time.sleep(10)
    began = time.monotonic()
    (os.killpg if group else os.kill)(process.pid, signum)
    _, stderr = process.communicate(timeout=60)
    return process, observer, time.monotonic() - began, stderr


def test_cancellation_leaves_no_process_and_keeps_evidence(namespace, output):
    process, observer, seconds, stderr = cancel(namespace, output, signal.SIGTERM, group=True)
    assert process.returncode == -signal.SIGTERM, stderr
    assert seconds < 8 and not exists(observer)
    found = cluster.Evidence(output)
    assert " tick 1\n" in found.text() + "\n"
    print(f"\ncancel took {seconds:.1f}s; gaps", [(g["reason"], g["count"]) for g in found.manifest["gaps"]])


def test_killing_the_observer_does_not_change_the_result(namespace, output):
    start = cluster.command(namespace, output, cluster.shell(ticker(namespace, output) + "; sleep 8; exit 5"))
    process = subprocess.Popen(start, env=cluster.environment(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True)
    observer = observer_of(process.pid)
    time.sleep(6)
    os.kill(observer, signal.SIGKILL)
    _, stderr = process.communicate(timeout=60)
    assert process.returncode == 5 and "stopped unexpectedly" in stderr
    assert "(incomplete)" in stderr
    assert list(output.glob("run-*/logs/*")), "evidence written before the failure was lost"


def test_frozen_observer_does_not_change_the_result(namespace, output):
    start = cluster.command(namespace, output, cluster.shell(ticker(namespace, output) + "; sleep 5; exit 4"))
    process = subprocess.Popen(start, env=cluster.environment(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True)
    observer = observer_of(process.pid)
    time.sleep(3)
    os.kill(observer, signal.SIGSTOP)
    _, stderr = process.communicate(timeout=90)
    assert process.returncode == 4 and "stopped responding" in stderr and not exists(observer)


def test_unreachable_cluster(namespace, output, tmp_path):
    config = cluster.kubeconfig_for(tmp_path, {"token": "synthetic"})
    broken = json.loads(config.read_text())
    broken["clusters"][0]["cluster"]["server"] = "https://127.0.0.1:1"
    config.write_text(json.dumps(broken))
    result = cluster.observe(namespace, output, ["sh", "-c", "exit 3"], kubeconfig=config)
    assert result.returncode == 3 and "could not be reached" in result.stderr
    assert result.seconds < 45
