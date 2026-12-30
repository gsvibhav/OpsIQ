import json
import os
import secrets
import subprocess

import pytest

from . import cluster


def pytest_collection_modifyitems(config, items):
    if os.environ.get("OPSIQ_E2E") != "1":
        for item in items:
            if "e2e" in item.path.parts:
                item.add_marker(pytest.mark.skip(reason="needs the opsiq-dev cluster (set OPSIQ_E2E=1)"))


@pytest.fixture(scope="session", autouse=True)
def dev_cluster_only():
    """Refuse to run against anything but the local development cluster."""
    if os.environ.get("OPSIQ_E2E") != "1":
        return
    view = subprocess.run(["kubectl", "--context", cluster.CONTEXT, "config", "view", "--minify", "-o", "json"],
                          capture_output=True, text=True, check=True)
    server = json.loads(view.stdout)["clusters"][0]["cluster"]["server"]
    assert server.startswith("https://127.0.0.1:"), "e2e tests run only against a local cluster"
    assert os.environ.get("KUBECONFIG", "").endswith(".dev/kubeconfig"), "use the project's private kubeconfig"


@pytest.fixture
def namespace(tmp_path, request):
    name = f"m3-{secrets.token_hex(4)}"
    cluster.kubectl("create", "namespace", name)
    if cluster.READONLY:
        cluster.observer = cluster.read_only(name, tmp_path)
    yield name
    cluster.observer = None
    cluster.kubectl("delete", "namespace", name, "--wait=false", check=False)


@pytest.fixture(autouse=True)
def nothing_forbidden(tmp_path, request):
    """Under the read-only Role no test may lack a permission, unless removing one is its subject."""
    yield
    if not cluster.READONLY or request.node.get_closest_marker("missing_permission"):
        return
    denied = [
        (str(path.relative_to(tmp_path)), gap["source"])
        for path in tmp_path.rglob("run-*/manifest.json")
        for gap in json.loads(path.read_text())["gaps"] if gap["reason"] == "Forbidden"
    ]
    assert not denied, f"the shipped Role was not enough: {denied}"


@pytest.fixture
def output(tmp_path):
    return tmp_path / "evidence"
