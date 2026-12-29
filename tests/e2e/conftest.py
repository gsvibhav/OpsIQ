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
def namespace():
    name = f"m3-{secrets.token_hex(4)}"
    cluster.kubectl("create", "namespace", name)
    yield name
    cluster.kubectl("delete", "namespace", name, "--wait=false", check=False)


@pytest.fixture
def output(tmp_path):
    return tmp_path / "evidence"
