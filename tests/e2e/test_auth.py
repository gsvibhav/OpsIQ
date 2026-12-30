"""Authentication, RBAC and API errors against a real cluster."""

import asyncio
import json
import subprocess
import sys

import pytest

from opsiq.k8s.client import Api
from opsiq.k8s.watch import Watcher

from . import cluster


def app(namespace, output):
    path = output.parent / "d.json"
    path.write_text(json.dumps(cluster.deployment(
        namespace, "a", [cluster.container("api", "echo INFO hello; sleep 3600")])))
    return cluster.shell(f"KUBECTL apply -f {path}; sleep 8; exit 1")


def observed(namespace, output, tmp_path, **kwargs):
    config = cluster.kubeconfig_for(tmp_path, {"token": cluster.token(namespace, "observer")})
    result = cluster.observe(namespace, output, app(namespace, output), kubeconfig=config, **kwargs)
    assert result.returncode == 1, result.stderr
    return result, cluster.Evidence(output)


def test_the_read_only_role_is_sufficient(namespace, output, tmp_path):
    cluster.account(namespace)
    result, found = observed(namespace, output, tmp_path)
    assert "INFO hello" in found.text() and found.of("KubeEvent")
    assert not found.manifest["gaps"] or all(g["reason"] == "ObservationEnded" for g in found.manifest["gaps"])
    assert "RBAC" not in result.stderr


@pytest.mark.missing_permission
def test_without_log_permission_403_is_reported_once(namespace, output, tmp_path):
    cluster.account(namespace, skip=("pods/log",))
    result, found = observed(namespace, output, tmp_path)
    gaps = found.gaps("Forbidden", "logs")
    assert len(gaps) == 1 and gaps[0]["count"] == 1 and not found.logs
    assert found.of("StateTransition")


@pytest.mark.missing_permission
def test_without_job_permission_the_rest_is_observed(namespace, output, tmp_path):
    cluster.account(namespace, skip=("jobs",))
    result, found = observed(namespace, output, tmp_path)
    assert [(g["resource"]["kind"], g["count"]) for g in found.gaps("Forbidden")] == [("Job", 1)]
    assert "INFO hello" in found.text() and "(RBAC)" in result.stderr


def test_real_401_is_recovered_by_reloading_credentials(namespace, output, tmp_path):
    cluster.account(namespace)
    user = cluster.exec_plugin(tmp_path, namespace, duration=3600, bad_first=True)
    config = cluster.kubeconfig_for(tmp_path, user)
    cluster.observe(namespace, output, app(namespace, output), kubeconfig=config)
    found = cluster.Evidence(output)
    assert "INFO hello" in found.text() and found.gaps("CredentialsReloaded")
    assert len((tmp_path / "calls").read_text().splitlines()) == 2


def test_wrong_credentials_do_not_change_the_command_result(namespace, output, tmp_path):
    config = cluster.kubeconfig_for(tmp_path, {"token": "synthetic-invalid-token"})
    result = cluster.observe(namespace, output, ["sh", "-c", "exit 7"], kubeconfig=config)
    assert result.returncode == 7 and "authentication failed" in result.stderr
    assert "synthetic-invalid-token" not in result.stderr


def test_real_410_from_an_expired_resource_version(namespace):
    gaps, seen = [], []

    async def main():
        api = Api(*cluster.observer_api())
        await api.connect()
        watcher = Watcher(api, "Pod", namespace, api.core.list_namespaced_pod, None,
                          lambda *args: seen.append(args), lambda *args, **kw: gaps.append(args),
                          lambda: "2030-01-01T00:00:00Z")
        relist, calls = watcher._relist, []

        async def stale_first():
            version = await relist()
            calls.append(version)
            return "1" if len(calls) == 1 else version

        watcher._relist = stale_first
        task = asyncio.create_task(watcher.run())
        await asyncio.sleep(4)
        task.cancel()
        await api.close()
        return len(calls)

    assert asyncio.run(main()) == 2
    assert [g[1] for g in gaps] == ["ResourceVersionExpired"]


def test_hung_credential_plugin_delays_the_command_only_briefly(namespace, output, tmp_path):
    marker = f"opsiq-hung-plugin-{namespace}"
    user = {"exec": {"apiVersion": "client.authentication.k8s.io/v1", "command": sys.executable,
                     "args": ["-c", "import time; time.sleep(600)", marker], "interactiveMode": "Never"}}
    config = cluster.kubeconfig_for(tmp_path, user)
    result = cluster.observe(namespace, output, ["sh", "-c", "exit 6"], kubeconfig=config)
    assert result.returncode == 6 and result.seconds < 45
    left = subprocess.run(["ps", "ax", "-o", "command="], capture_output=True, text=True).stdout
    assert marker not in left, "the credential plug-in outlived the observer"
