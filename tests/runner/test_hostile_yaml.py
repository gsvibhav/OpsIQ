"""SR-004 through the real command line: the command still runs, with its own exit code."""

import json

import pytest

from ..unit.test_yaml_limits import bomb, workload

REAL = "opsiq.observer.kube:create"


@pytest.mark.parametrize("where", ["manifest", "kubeconfig"])
def test_hostile_yaml_does_not_change_the_command(cli, tmp_path, where):
    ran = tmp_path / "ran"
    kubectl = tmp_path / "kubectl"
    kubectl.write_text(f"#!/bin/sh\n: > '{ran}'\necho applied\nexit 7\n")
    kubectl.chmod(0o755)
    config = tmp_path / "config"
    config.write_text(json.dumps({
        "apiVersion": "v1", "kind": "Config", "current-context": "c",
        "clusters": [{"name": "c", "cluster": {"server": "http://127.0.0.1:1"}}],
        "users": [{"name": "u", "user": {"token": "t"}}],
        "contexts": [{"name": "c", "context": {"cluster": "c", "user": "u"}}],
    }) + ("\n" if where == "manifest" else ""))
    manifest = tmp_path / "m.yaml"
    manifest.write_text(workload("[x]"))
    if where == "manifest":
        manifest.write_text(bomb() + workload("*a8"))
    else:
        config.write_text("apiVersion: v1\nkind: Config\n" + bomb())
    result = cli([str(kubectl), "--kubeconfig", str(config), "apply", "-f", str(manifest)], backend=REAL,
                 options=("--output-dir", str(tmp_path / "out")))
    assert result.returncode == 7 and result.stdout == b"applied\n" and ran.exists()
    expected = b"too complex" if where == "manifest" else b"could not be resolved"
    assert expected in result.stderr and b"CANARY" not in result.stderr
    assert b"workload health: unknown" in result.stderr
