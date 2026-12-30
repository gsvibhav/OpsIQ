"""When a workload counts as healthy, unhealthy or unknown."""

import pytest

from opsiq.health.evaluate import Tracker
from opsiq.observer.protocol import Health


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


def deployment(*, replicas=1, total=None, ready=None, updated=None, available=None, generation=1, observed=None,
               conditions=()):
    status = {"observedGeneration": observed or generation, "replicas": replicas if total is None else total,
              "readyReplicas": replicas if ready is None else ready,
              "updatedReplicas": replicas if updated is None else updated,
              "availableReplicas": replicas if available is None else available,
              "conditions": [{"type": t, "status": s, "reason": r} for t, s, r in conditions]}
    return {"metadata": {"generation": generation}, "spec": {"replicas": replicas}, "status": status}


def pod(ready=True, *, restarts=0, waiting=None, phase="Running", deleting=False, scheduled=None, init=False):
    container = {"name": "c", "restartCount": restarts, "state": {"waiting": {"reason": waiting}} if waiting else {}}
    conditions = [{"type": "Ready", "status": "True" if ready else "False"}]
    if scheduled:
        conditions.append({"type": "PodScheduled", "status": "False", "reason": scheduled})
    metadata = {"deletionTimestamp": "x"} if deleting else {}
    field = "initContainerStatuses" if init else "containerStatuses"
    return {"metadata": metadata, "status": {"phase": phase, "conditions": conditions, field: [container]}}


def tracker():
    clock = Clock()
    return Tracker(clock), clock


def test_momentary_readiness_is_not_health():
    health, clock = tracker()
    health.observe("Deployment", "d", deployment(), False)
    health.observe("Pod", "p", pod(), False)
    assert health.current("d", ["p"]).health is Health.UNKNOWN
    clock.now += 3
    health.observe("Pod", "p", pod(False, restarts=1), False)
    clock.now += 20
    health.observe("Pod", "p", pod(True, restarts=1), False)  # briefly ready again
    assert health.current("d", ["p"]).health is not Health.HEALTHY


def test_healthy_needs_every_replica_stable():
    health, clock = tracker()
    health.observe("Deployment", "d", deployment(), False)
    health.observe("Pod", "p", pod(), False)
    health.current("d", ["p"])
    clock.now += 11
    verdict = health.current("d", ["p"])
    assert (verdict.health, verdict.conclusive) == (Health.HEALTHY, True)


def test_old_pod_serving_does_not_make_a_rollout_healthy():
    health, clock = tracker()
    # counters are full thanks to the old pod, but there are two replicas and the new one is not ready
    health.observe("Deployment", "d", deployment(total=2, ready=1, updated=1, available=1), False)
    health.observe("Pod", "old", pod(), True)
    health.observe("Pod", "new", pod(False), False)
    clock.now += 60
    assert health.current("d", ["old", "new"]).reason == "RolloutIncomplete"


@pytest.mark.parametrize(("status", "after", "code"), [
    (pod(False, waiting="CrashLoopBackOff", restarts=1), 6, "CrashLoop"),
    (pod(False, restarts=2), 6, "CrashLoop"),
    (pod(False, waiting="ImagePullBackOff", phase="Pending"), 6, "ImagePull"),
    (pod(False, waiting="ErrImagePull", phase="Pending"), 11, "ImagePull"),
    (pod(False, waiting="CreateContainerConfigError", phase="Pending"), 11, "ContainerConfig"),
    (pod(False, scheduled="Unschedulable", phase="Pending"), 31, "Unschedulable"),
])
def test_conclusive_failures(status, after, code):
    health, clock = tracker()
    health.observe("Deployment", "d", deployment(ready=0, available=0), False)
    health.observe("Pod", "p", status, False)
    clock.now += after
    health.tick()
    clock.now += 6
    verdict = health.current("d", ["p"])
    assert (verdict.health, verdict.reason, verdict.conclusive) == (Health.UNHEALTHY, code, True)


def test_a_transient_pull_error_is_not_a_failure():
    health, clock = tracker()
    health.observe("Deployment", "d", deployment(ready=0, available=0), False)
    health.observe("Pod", "p", pod(False, waiting="ErrImagePull", phase="Pending"), False)
    clock.now += 3
    assert health.current("d", ["p"]).health is Health.UNKNOWN


def test_probe_failure_takes_time_and_never_ends_observation_early():
    health, clock = tracker()
    health.observe("Deployment", "d", deployment(ready=0, available=0), False)
    health.observe("Pod", "p", pod(False), False)
    health.event("p", "Unhealthy", 5)
    clock.now += 20
    assert health.current("d", ["p"]).health is Health.UNKNOWN
    clock.now += 15
    verdict = health.current("d", ["p"])
    assert (verdict.health, verdict.reason, verdict.conclusive) == (Health.UNHEALTHY, "ProbeFailure", False)


def test_slow_start_without_probe_failures_is_unknown():
    health, clock = tracker()
    health.observe("Deployment", "d", deployment(ready=0, available=0), False)
    health.observe("Pod", "p", pod(False), False)
    clock.now += 600
    assert health.current("d", ["p"]).health is Health.UNKNOWN


def test_a_failed_pod_removed_by_rollback_is_remembered():
    health, clock = tracker()
    health.observe("Pod", "p", pod(False), False)
    health.event("p", "Unhealthy", 4)
    clock.now += 16
    health.observe("Pod", "p", pod(False, deleting=True), False)
    health.deleted("p")
    assert health.past_failure(["p"]) == "ProbeFailure"


def test_deletion_alone_is_not_a_failure():
    health, clock = tracker()
    health.observe("Pod", "p", pod(), False)
    health.observe("Pod", "p", pod(False, restarts=0, deleting=True), False)
    health.deleted("p")
    assert health.past_failure(["p"]) is None


def test_old_restarts_of_an_existing_pod_do_not_count():
    health, clock = tracker()
    health.observe("Deployment", "d", deployment(), False)
    health.observe("Pod", "p", pod(restarts=7), True)
    health.current("d", ["p"])
    clock.now += 11
    assert health.current("d", ["p"]).health is Health.HEALTHY


@pytest.mark.parametrize(("item", "verdict"), [
    (deployment(generation=2, observed=1), Health.UNKNOWN),
    (deployment(ready=0, available=0, conditions=[("Progressing", "False", "ProgressDeadlineExceeded")]),
     Health.UNHEALTHY),
    (deployment(replicas=0), Health.HEALTHY),
])
def test_deployment_status(item, verdict):
    health, clock = tracker()
    health.observe("Deployment", "d", item, False)
    health.current("d", [])
    clock.now += 11
    assert health.current("d", []).health is verdict


def test_job_outcomes_and_retries():
    health, clock = tracker()
    job = {"metadata": {}, "spec": {}, "status": {}}
    health.observe("Job", "j", job, False)
    health.observe("Pod", "p", pod(False, phase="Failed"), False)
    assert health.current("j", ["p"]).reason == "JobRunning"  # one failed attempt may be retried
    for kind, expected in (("Complete", Health.HEALTHY), ("Failed", Health.UNHEALTHY)):
        health.observe("Job", "j", {**job, "status": {"conditions": [{"type": kind, "status": "True"}]}}, False)
        assert health.current("j", ["p"]).health is expected
