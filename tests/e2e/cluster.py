"""Helpers for tests against the dedicated local ``opsiq-dev`` cluster. Synthetic data only."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).parents[2]
CONTEXT = "opsiq-dev"
LABEL = "app.kubernetes.io/instance"
IMAGE = "busybox:1.36"


def kubectl(*args, stdin=None, check=True, timeout=120):
    result = subprocess.run(
        ["kubectl", "--context", CONTEXT, *args], input=stdin, capture_output=True, text=True, timeout=timeout
    )
    if check and result.returncode:
        raise AssertionError(f"kubectl {args[0]} failed: {result.stderr[-500:]}")
    return result.stdout


def apply(*objects):
    kubectl("apply", "-f", "-", stdin=json.dumps({"apiVersion": "v1", "kind": "List", "items": list(objects)}))


def container(name, script, **extra):
    return {
        "name": name, "image": IMAGE, "command": ["sh", "-c", script],
        "resources": {"requests": {"cpu": "1m", "memory": "4Mi"}, "limits": {"memory": "32Mi"}}, **extra,
    }


def deployment(namespace, name, containers, *, replicas=1, init=(), release="app", extra=None):
    labels = {LABEL: release, "name": name}
    pod = {"terminationGracePeriodSeconds": 1, "containers": list(containers), **(extra or {})}
    if init:
        pod["initContainers"] = list(init)
    return {
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": name, "namespace": namespace, "labels": labels},
        "spec": {"replicas": replicas, "selector": {"matchLabels": {"name": name}},
                 "template": {"metadata": {"labels": labels}, "spec": pod}},
    }


def token(namespace, account, duration="1h"):
    return kubectl("-n", namespace, "create", "token", account, f"--duration={duration}").strip()


def account(namespace, name="observer", skip=()):
    """A ServiceAccount holding only the shipped read-only rules (minus ``skip`` resources)."""
    rules = [
        ([""], ["pods", "pods/log", "events"]),
        (["apps"], ["deployments", "replicasets", "statefulsets", "daemonsets"]),
        (["batch"], ["jobs"]),
    ]
    apply(
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": namespace}},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
         "metadata": {"name": name, "namespace": namespace},
         "rules": [{"apiGroups": g, "resources": [r for r in res if r not in skip], "verbs": ["get", "list", "watch"]}
                   for g, res in rules if any(r not in skip for r in res)]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
         "metadata": {"name": name, "namespace": namespace},
         "subjects": [{"kind": "ServiceAccount", "name": name, "namespace": namespace}],
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name}},
    )


def kubeconfig_for(folder, user):
    """A private kubeconfig for the dev cluster with the given ``user`` stanza."""
    raw = json.loads(kubectl("config", "view", "--raw", "--minify", "-o", "json"))
    cluster = raw["clusters"][0]["cluster"]
    if "certificate-authority" in cluster:
        data = Path(cluster.pop("certificate-authority")).read_bytes()
        cluster["certificate-authority-data"] = base64.b64encode(data).decode()
    config = {
        "apiVersion": "v1", "kind": "Config", "current-context": "test",
        "clusters": [{"name": "c", "cluster": cluster}],
        "users": [{"name": "u", "user": user}],
        "contexts": [{"name": "test", "context": {"cluster": "c", "user": "u"}}],
    }
    path = Path(folder) / "kubeconfig"
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    return path


def exec_plugin(folder, namespace, *, duration, bad_first=False):
    """Credential plug-in that issues real ServiceAccount tokens and logs only when it ran."""
    folder = Path(folder)
    script = folder / "plugin.py"
    script.write_text(f"""import datetime, json, pathlib, subprocess
log = pathlib.Path({str(folder / 'calls')!r})
calls = len(log.read_text().splitlines()) if log.exists() else 0
with log.open("a") as handle:
    handle.write(datetime.datetime.now(datetime.timezone.utc).isoformat() + "\\n")
if {bad_first!r} and calls == 0:
    token, expires = "synthetic-invalid-token", None
else:
    token = subprocess.run(["kubectl", "--kubeconfig", {os.environ['KUBECONFIG']!r}, "--context", {CONTEXT!r},
        "-n", {namespace!r}, "create", "token", "observer", "--duration={duration}s"],
        capture_output=True, text=True, check=True).stdout.strip()
    expires = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds={duration})
status = {{"token": token}}
if expires:
    status["expirationTimestamp"] = expires.strftime("%Y-%m-%dT%H:%M:%SZ")
print(json.dumps({{"apiVersion": "client.authentication.k8s.io/v1", "kind": "ExecCredential", "status": status}}))
""")
    return {"exec": {"apiVersion": "client.authentication.k8s.io/v1", "command": sys.executable,
                     "args": [str(script)], "interactiveMode": "Never"}}


def _order(at):
    if not at:
        return ""
    seconds, _, fraction = at.rstrip("Z").partition(".")
    return f"{seconds}.{fraction:0<9}"


class Evidence:
    def __init__(self, base):
        runs = sorted(Path(base).glob("run-*"))
        assert len(runs) == 1, runs
        self.path = runs[0]
        self.manifest = json.loads((self.path / "manifest.json").read_text())
        records = self.path / "records.jsonl"
        self.records = [json.loads(x) for x in records.read_text().splitlines()] if records.exists() else []
        self.logs = {}
        # segment files are a ring: only the timestamps give the order
        items = [json.loads(line) for file in sorted((self.path / "logs").iterdir())
                 for line in file.read_text().splitlines()]
        for item in sorted(items, key=lambda i: _order(i["at"])):
            c = item["container"]
            key = (c["pod"]["name"], c["container"], c["restart_count"], item["previous"])
            self.logs.setdefault(key, []).append(item["text"])

    def of(self, kind):
        return [r for r in self.records if r["type"] == kind]

    def gaps(self, reason=None, source=None):
        return [g for g in self.manifest["gaps"]
                if (reason is None or g["reason"] == reason) and (source is None or g["source"] == source)]

    def text(self, name=None):
        return "\n".join(t for (_, c, _, _), lines in self.logs.items() if name in (None, c) for t in lines)

    def everything(self):
        return b"".join(p.read_bytes() for p in self.path.rglob("*") if p.is_file())


def command(namespace, output, run, *, options=(), selector=f"{LABEL}=app", kubeconfig=None):
    """Argument vector of ``opsiq observe`` around ``run``."""
    scope = ["-n", namespace, "-l", selector, "--output-dir", str(output)]
    scope += ["--kubeconfig", str(kubeconfig)] if kubeconfig else ["--kube-context", CONTEXT]
    code = "from opsiq.cli.main import main; main()"
    return [sys.executable, "-c", code, "observe", *scope, *options, "--", *run]


def environment():
    return {**os.environ, "PYTHONPATH": str(ROOT / "src")}


def observe(namespace, output, run, *, timeout=300, **kwargs):
    began = time.monotonic()
    result = subprocess.run(command(namespace, output, run, **kwargs), capture_output=True, text=True,
                            env=environment(), timeout=timeout, cwd=str(output.parent))
    result.seconds = time.monotonic() - began
    return result


def shell(script):
    """A wrapped command that runs kubectl against the dev cluster."""
    return ["sh", "-c", script.replace("KUBECTL", f"kubectl --context {CONTEXT}")]
