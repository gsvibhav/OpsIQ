"""The shipped observer Role: what it can do, and what happens when part of it is missing."""

import json
import subprocess

import pytest

from . import cluster
from .test_deploy import kubectl, observe, write

RESOURCES = ["pods", "pods/log", "events", "deployments", "replicasets", "statefulsets", "daemonsets", "jobs"]


def can_i(config, namespace, verb, resource):
    resource, _, sub = resource.partition("/")
    argv = ["kubectl", "--kubeconfig", str(config), "-n", namespace, "auth", "can-i", verb, resource]
    if sub:
        argv.append(f"--subresource={sub}")
    return subprocess.run(argv, capture_output=True, text=True).stdout.strip() == "yes"


def test_the_shipped_role_is_read_only():
    rules = cluster.role_rules()
    assert {verb for rule in rules for verb in rule["verbs"]} == {"get", "list", "watch"}
    assert sorted(r for rule in rules for r in rule["resources"]) == sorted(RESOURCES)


def test_the_observer_identity_cannot_change_or_read_sensitive_resources(namespace, tmp_path):
    config = cluster.read_only(namespace, tmp_path)
    assert all(can_i(config, namespace, verb, resource)
               for resource in RESOURCES if resource != "pods/log" for verb in ("get", "list", "watch"))
    assert can_i(config, namespace, "get", "pods/log")
    denied = ["secrets", "configmaps", "serviceaccounts", "roles", "rolebindings", "persistentvolumeclaims"]
    assert not [(v, r) for r in denied for v in ("get", "list", "watch") if can_i(config, namespace, v, r)]
    writes = [*RESOURCES, *denied, "pods/exec", "pods/attach", "pods/portforward", "serviceaccounts/token"]
    assert not [(v, r) for r in writes for v in ("create", "update", "patch", "delete", "deletecollection")
                if can_i(config, namespace, v, r)]
    assert not can_i(config, "default", "list", "pods") and not can_i(config, "kube-system", "list", "pods")


def limited(namespace, output, skip, script="echo 'INFO up'; sleep 3600"):
    """A healthy or broken app, deployed as admin and observed with part of the Role removed."""
    config = cluster.read_only(namespace, output.parent, skip=skip)
    body = cluster.deployment(namespace, "web", [cluster.container("api", script)])
    path = write(output.parent / "app.json", body)
    options = ["--kubeconfig", str(config), "--kube-context", "test", "--fail-on-unhealthy",
               "--observe-timeout", "30"]
    return observe(output, kubectl("apply", "-f", path), options=options)


@pytest.mark.missing_permission
@pytest.mark.parametrize("missing", RESOURCES)
def test_a_missing_permission_is_reported_and_changes_nothing(namespace, output, missing):
    result = limited(namespace, output, (missing,))
    assert result.returncode == 0, result.stderr  # the deployment's own status
    assert "(RBAC)" in result.stderr or "forbidden" in result.stderr.lower(), result.stderr
    found = cluster.Evidence(output)
    assert found.gaps("Forbidden"), found.manifest["gaps"]
    document = json.loads((found.path / "report.json").read_text())
    assert any(g["reason"] == "Forbidden" for g in document["evidence"]["gaps"])
    assert "Forbidden" in (found.path / "report.md").read_text()


@pytest.mark.missing_permission
def test_no_permission_at_all_changes_nothing(namespace, output):
    result = limited(namespace, output, tuple(RESOURCES))
    assert result.returncode == 0, result.stderr
    assert "(RBAC)" in result.stderr or "forbidden" in result.stderr.lower(), result.stderr
    assert "healthy" not in result.stderr.replace("unhealthy", ""), result.stderr
