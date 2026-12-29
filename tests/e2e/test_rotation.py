"""Log rotation on the node. Needs a node configured to rotate at a few tens of kilobytes."""

import json
import os

import pytest

from . import cluster

pytestmark = pytest.mark.skipif(os.environ.get("OPSIQ_E2E_ROTATION") != "1", reason="set OPSIQ_E2E_ROTATION=1")


@pytest.mark.parametrize("pause,total", [("0.05", 3000), ("0.002", 3000), ("0", 100000)])
def test_following_a_rotating_log(namespace, output, pause, total):
    script = (f'pad=$(head -c 150 /dev/zero | tr "\\0" x); i=0; while [ $i -lt {total} ]; do i=$((i+1)); '
              f'echo "INFO $pad $i"; usleep {int(float(pause) * 1e6)}; done; sleep 600')
    path = output.parent / "d.json"
    path.write_text(json.dumps(cluster.deployment(namespace, "r", [cluster.container("c", script)])))
    wait = 170 if pause == "0.05" else 60
    cluster.observe(namespace, output, cluster.shell(f"KUBECTL apply -f {path}; sleep {wait}; exit 1"))
    found = cluster.Evidence(output)
    numbers = [int(t.rsplit(" ", 1)[1]) for t in found.text("c").splitlines()]
    # the store keeps the head and the newest lines, so loss is judged inside each kept block
    discarded = sum(g["count"] for g in found.gaps("OldLinesDiscarded"))
    missing = numbers[-1] - len(set(numbers))
    print(f"\npause {pause}s: last {numbers[-1]}, stored {len(numbers)}, discarded by limits {discarded}, "
          f"lost unseen {missing - discarded}, gaps {sorted({g['reason'] for g in found.manifest['gaps']})}")
    assert numbers == sorted(set(numbers))
    assert found.manifest["log_completeness"] == "not_guaranteed"
