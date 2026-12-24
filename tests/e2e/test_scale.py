"""Stream limits and observer memory with many and noisy containers."""

import json
import subprocess
import threading
import time

from . import cluster
from .test_disruption import observer_of


def sampled(namespace, output, script, **kwargs):
    """Run observed and return (returncode, stderr, peak observer RSS in MiB)."""
    start = cluster.command(namespace, output, cluster.shell(script), **kwargs)
    process = subprocess.Popen(start, env=cluster.environment(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True)
    observer = observer_of(process.pid)
    peak = [0]

    def sample():
        while process.poll() is None:
            out = subprocess.run(["ps", "-o", "rss=", "-p", str(observer)], capture_output=True, text=True).stdout
            peak[0] = max(peak[0], int(out.strip() or 0))
            time.sleep(0.2)

    thread = threading.Thread(target=sample)
    thread.start()
    _, stderr = process.communicate(timeout=600)
    thread.join()
    return process.returncode, stderr, peak[0] / 1024


def manifest_file(output, obj):
    path = output.parent / "d.json"
    path.write_text(json.dumps(obj))
    return path


def test_150_containers(namespace, output):
    say = 'i=0; while true; do i=$((i+1)); echo "INFO line $i"; sleep 2; done'
    small = [cluster.container(f"c{i}", say, resources={"requests": {"cpu": "1m", "memory": "2Mi"}}) for i in range(5)]
    path = manifest_file(output, cluster.deployment(namespace, "wide", small, replicas=30))
    code, stderr, peak = sampled(
        namespace, output,
        f"KUBECTL apply -f {path}; KUBECTL -n {namespace} rollout status deploy/wide --timeout=240s; sleep 10",
        options=["--observe-timeout", "15"])
    assert code == 0, stderr
    found = cluster.Evidence(output)
    skipped = found.gaps("StreamLimit")
    print(f"\n150 containers: streamed {len(found.logs)}, skipped {len(skipped)}, peak observer RSS {peak:.0f} MiB, "
          f"other gaps {sorted({g['reason'] for g in found.manifest['gaps']})}")
    assert len(found.logs) == 50 and len(skipped) == 100 and peak < 300
    assert len([r for r in found.of("ResourceChange") if r["resource"]["kind"] == "Pod"]) >= 30


def test_log_flood_and_long_lines(namespace, output):
    flood = ('line=$(head -c 900 /dev/zero | tr "\\0" x); big=$(head -c 100000 /dev/zero | tr "\\0" y); '
             'echo "INFO start"; echo "$big"; echo "password=CANARYFLOOD123"; while true; do echo "INFO $line"; done')
    noisy = cluster.container("c", flood, resources={"limits": {"cpu": "500m", "memory": "64Mi"}})
    path = manifest_file(output, cluster.deployment(namespace, "flood", [noisy], replicas=8))
    code, stderr, peak = sampled(namespace, output, f"KUBECTL apply -f {path}; sleep 60; exit 1")
    assert code == 1, stderr
    found = cluster.Evidence(output)
    size = len(found.everything()) / 2**20
    print(f"\nflood: {len(found.logs)} streams, {size:.1f} MiB stored, peak observer RSS {peak:.0f} MiB, "
          f"gaps {[(g['reason'], g['count']) for g in found.manifest['gaps']][:12]}")
    assert len(found.logs) == 8 and peak < 300 and size < 50
    assert found.gaps("OldLinesDiscarded") and found.gaps("OversizedLines")
    assert b"CANARYFLOOD" not in found.everything()
    # Not asserted: that every log begins at its first line. A writer this fast rotates the node's log within
    # seconds, so the beginning can be gone before anyone can ask for it.
    print(f"logs starting at their first line: {sum(x[0].endswith('INFO start') for x in found.logs.values())} of 8")


def test_all_stream_slots_flooding(namespace, output):
    flood = 'line=$(head -c 500 /dev/zero | tr "\\0" x); while true; do echo "INFO $line"; done'
    containers = [cluster.container(f"c{i}", flood, resources={"requests": {"cpu": "1m", "memory": "4Mi"},
                                    "limits": {"cpu": "20m", "memory": "32Mi"}})
                  for i in range(5)]
    path = manifest_file(output, cluster.deployment(namespace, "storm", containers, replicas=12))
    code, stderr, peak = sampled(namespace, output,
                                 f"KUBECTL apply -f {path}; KUBECTL -n {namespace} rollout status deploy/storm "
                                 "--timeout=200s; sleep 60; exit 1")
    assert code == 1, stderr
    found = cluster.Evidence(output)
    size = len(found.everything()) / 2**20
    print(f"\nstorm: {len(found.logs)} streams, {size:.1f} MiB stored, peak observer RSS {peak:.0f} MiB, gap reasons "
          f"{sorted({g['reason'] for g in found.manifest['gaps']})}")
    unknown = found.gaps("LogAvailabilityUnknown")
    print(f"streams of unknown availability: {len(unknown)}, recovered at the end: "
          f"{len(found.gaps('StreamDeliveredNothing'))}")
    assert len(found.logs) + len(unknown) == 50, "a stream is missing without being recorded"
    assert peak < 300 and size < 50
