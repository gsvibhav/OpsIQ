"""A followed log beyond ten minutes and across token expiry. Takes about 13 minutes."""

import os

import pytest

from . import cluster

pytestmark = pytest.mark.skipif(os.environ.get("OPSIQ_E2E_LONG") != "1", reason="set OPSIQ_E2E_LONG=1")
SECONDS = 780
TOKEN_SECONDS = 600  # the shortest the API server issues


def test_followed_log_survives_token_expiry(namespace, output, tmp_path):
    cluster.account(namespace)
    user = cluster.exec_plugin(tmp_path, namespace, duration=TOKEN_SECONDS)
    config = cluster.kubeconfig_for(tmp_path, user)
    ticker = 'i=0; while true; do i=$((i+1)); echo "INFO tick $i"; sleep 5; done'
    cluster.apply(cluster.deployment(namespace, "ticker", [cluster.container("c", ticker)]))
    result = cluster.observe(namespace, output, ["sleep", str(SECONDS)], kubeconfig=config,
                             options=["--observe-timeout", "10"], timeout=SECONDS + 120)
    assert result.returncode == 0, result.stderr
    found = cluster.Evidence(output)
    ticks = [int(t.rsplit(" ", 1)[1]) for t in found.text("c").splitlines()]
    calls = (tmp_path / "calls").read_text().splitlines()
    print(f"\nticks {ticks[0]}..{ticks[-1]} ({len(ticks)}), plugin calls {len(calls)}, "
          f"gaps {[(g['source'], g['reason']) for g in found.manifest['gaps']]}")
    assert ticks == list(range(ticks[0], ticks[-1] + 1)), "lines lost or duplicated"
    assert len(ticks) >= SECONDS // 5 - 5
    assert len(calls) >= 2  # the credential was renewed
    assert not found.gaps("Unauthorized") and not found.gaps("CredentialsReloaded")
