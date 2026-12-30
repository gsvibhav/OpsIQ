"""How often the logs of pods removed by a rollback are captured. A local measurement only."""

import os
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest

from . import cluster
from .test_deploy import HELMS, SYNTH, helm, observe

RUNS = int(os.environ.get("OPSIQ_ROLLBACKS", "0"))


@pytest.mark.skipif(not RUNS, reason="set OPSIQ_ROLLBACKS=50 to measure")
@pytest.mark.parametrize("version", ["helm3", "helm4"])
def test_failed_pod_logs_survive_rollback(tmp_path, version):
    binary, flag = HELMS[version]

    def one(number):
        namespace = f"rb-{version}-{number}"
        folder = tmp_path / namespace
        folder.mkdir()
        cluster.kubectl("create", "namespace", namespace)
        try:
            common = ["--set", "grace=30"]
            subprocess.run(helm(namespace, "install", "app", SYNTH, *common, "--wait", "--timeout", "90s",
                                binary=binary), check=True, capture_output=True)
            run = helm(namespace, "upgrade", "app", SYNTH, *common, "--set", "mode=dbauth", flag, "--timeout", "20s",
                       binary=binary)
            options = []
            if cluster.READONLY:  # one identity per parallel namespace
                options = ["--kubeconfig", str(cluster.read_only(namespace, folder)), "--kube-context", "test"]
            result = observe(folder / "evidence", run, options=options)
            found = cluster.Evidence(folder / "evidence")
            captured = "SqlException: Login failed" in "\n".join(line for lines in found.logs.values()
                                                                 for line in lines)
            kept = "SqlException" in (found.path / "report.md").read_text()
            return result.returncode == 1, captured and kept and "SqlException" not in result.stderr
        finally:
            cluster.kubectl("delete", "namespace", namespace, "--wait=false", check=False)

    with ThreadPoolExecutor(5) as pool:
        outcomes = list(pool.map(one, range(RUNS)))
    failed = sum(f for f, _ in outcomes)
    captured = sum(c for _, c in outcomes)
    print(f"{version}: {RUNS} runs, {failed} rolled back, failed-pod logs captured in {captured}")
    assert failed == RUNS and captured >= RUNS * 48 / 50
