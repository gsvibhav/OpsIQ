"""Judge whether workloads are healthy, from counters and condition codes only.

healthy    every replica is the current revision, ready, and has stayed so for a while
unhealthy  positive evidence of failure that is still in effect
unknown    anything else, including a rollout that is merely not finished

A momentary "ready" is never enough: a container that crashes a few seconds after
starting is briefly available, and during a rolling update the counters can be
full while only the old pod is serving.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from ..observer.protocol import Health

STABLE_SECONDS = 10.0  # healthy must hold this long
FAILED_SECONDS = 5.0  # a conclusive failure is left to settle this long before finishing early
WAITING_SECONDS = 10.0  # image pull and container configuration errors can be transient
UNSCHEDULABLE_SECONDS = 30.0
UNREADY_SECONDS = 30.0  # with repeated probe failures
UNREADY_AFTER_FAILURE_SECONDS = 15.0
PROBE_FAILURES = 3
MOUNT_FAILURES = 3
CRASH_RESTARTS = 2
MAX_OBJECTS = 5000

_CONFIG_WAITING = {"CreateContainerConfigError", "CreateContainerError", "RunContainerError"}


@dataclass
class _Container:
    restarts: int = 0
    baseline: int = 0  # restarts before this run
    waiting: str | None = None
    waiting_since: float = 0.0


@dataclass
class _Pod:
    preexisting: bool = False
    ready: bool = False
    ready_since: float | None = None
    unready_since: float | None = None
    unschedulable_since: float | None = None
    phase: str | None = None
    deleting: bool = False
    gone: bool = False
    containers: dict[str, _Container] = field(default_factory=dict)
    probe_failures: int = 0
    mount_failures: int = 0
    failure: str | None = None  # remembered after the pod is gone
    failed_at: float = 0.0


@dataclass
class _Workload:
    kind: str
    item: dict[str, Any]
    gone: bool = False
    complete_since: float | None = None


@dataclass(frozen=True)
class Verdict:
    health: Health
    reason: str
    conclusive: bool = False  # nothing more needs to be waited for


def _number(value: object) -> int:
    return value if type(value) is int else 0


def _condition(status: dict[str, Any], kind: str) -> dict[str, Any]:
    return next((c for c in status.get("conditions") or [] if c.get("type") == kind), {})


class Tracker:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.command_failed = False
        self.pods: dict[str, _Pod] = {}
        self.workloads: dict[str, _Workload] = {}

    # ------------------------------------------------------------------ input
    def observe(self, kind: str, uid: str, item: dict[str, Any], preexisting: bool) -> None:
        if len(self.pods) + len(self.workloads) >= MAX_OBJECTS and uid not in self.pods and uid not in self.workloads:
            return
        if kind != "Pod":
            workload = self.workloads.get(uid)
            if workload is None:
                self.workloads[uid] = workload = _Workload(kind, item)
            workload.item, workload.gone = item, False
            return
        now = self.clock()
        pod = self.pods.get(uid)
        first = pod is None
        if pod is None:
            pod = self.pods[uid] = _Pod(preexisting=preexisting)
        status = item.get("status") or {}
        pod.phase = status.get("phase")
        deleting = bool(item["metadata"].get("deletionTimestamp"))
        if deleting:
            if not pod.deleting:
                self._judge(pod, replaced=True)  # last look before it goes
            pod.deleting = True
            return  # containers stopped by deletion say nothing about health
        pod.deleting = False
        pod.ready = _condition(status, "Ready").get("status") == "True"
        if pod.ready:
            pod.ready_since = pod.ready_since if pod.ready_since is not None else now
            pod.unready_since = None
        else:
            pod.ready_since = None
            pod.unready_since = pod.unready_since if pod.unready_since is not None else now
        scheduled = _condition(status, "PodScheduled")
        if scheduled.get("status") == "False" and scheduled.get("reason") == "Unschedulable":
            pod.unschedulable_since = pod.unschedulable_since or now
        else:
            pod.unschedulable_since = None
        for entry in [*(status.get("initContainerStatuses") or []), *(status.get("containerStatuses") or [])]:
            state = entry.get("state") or {}
            known = pod.containers.get(entry["name"])
            restarts = _number(entry.get("restartCount"))
            if known is None:
                known = pod.containers[entry["name"]] = _Container(baseline=restarts if preexisting and first else 0)
            known.restarts = restarts
            waiting = (state.get("waiting") or {}).get("reason")
            if waiting != known.waiting:
                known.waiting, known.waiting_since = waiting, now
        self._judge(pod)

    def event(self, uid: str, reason: str, count: int) -> None:
        pod = self.pods.get(uid)
        if pod is None:
            return
        if reason == "Unhealthy":
            pod.probe_failures = max(pod.probe_failures, count)
        elif reason in ("FailedMount", "FailedAttachVolume"):
            pod.mount_failures = max(pod.mount_failures, count)

    def deleted(self, uid: str) -> None:
        if uid in self.pods:
            if not self.pods[uid].deleting:
                self._judge(self.pods[uid], replaced=True)
            self.pods[uid].gone = True
        if uid in self.workloads:
            self.workloads[uid].gone = True

    def tick(self) -> None:
        for pod in self.pods.values():
            if not pod.gone and not pod.deleting:
                self._judge(pod)

    # ------------------------------------------------------------------ judgement
    def _failure(self, pod: _Pod, replaced: bool = False) -> str | None:
        now = self.clock()
        for container in pod.containers.values():
            waited = now - container.waiting_since
            if container.waiting in ("ImagePullBackOff", "InvalidImageName") or (
                    container.waiting == "ErrImagePull" and waited >= WAITING_SECONDS):
                return "ImagePull"
            if container.waiting in _CONFIG_WAITING and waited >= WAITING_SECONDS:
                return "ContainerConfig"
            if container.waiting == "CrashLoopBackOff" or container.restarts - container.baseline >= CRASH_RESTARTS:
                return "CrashLoop"
        if pod.phase == "Failed":
            return "PodFailed"
        if pod.unschedulable_since is not None and now - pod.unschedulable_since >= UNSCHEDULABLE_SECONDS:
            return "Unschedulable"
        if pod.mount_failures >= MOUNT_FAILURES and pod.phase == "Pending":
            return "VolumeMount"
        # a pod being taken away, or a failed command, leaves no time for it to become ready
        limit = UNREADY_AFTER_FAILURE_SECONDS if self.command_failed or replaced else UNREADY_SECONDS
        if (pod.probe_failures >= PROBE_FAILURES and pod.unready_since is not None
                and now - pod.unready_since >= limit):
            return "ProbeFailure"
        return None

    def _judge(self, pod: _Pod, replaced: bool = False) -> None:
        found = self._failure(pod, replaced)
        if found and pod.failure is None:
            pod.failure, pod.failed_at = found, self.clock()

    def _active(self, pod: _Pod) -> str | None:
        """A failure that is still in effect: a pod that has since stayed ready has recovered."""
        now = self.clock()
        if pod.ready_since is not None and now - pod.ready_since >= STABLE_SECONDS:
            return None
        return self._failure(pod) or (pod.failure if not pod.ready else None)

    def past_failure(self, pod_uids: Iterable[str]) -> str | None:
        """Any failure seen in these pods, whether or not they still exist."""
        return next((self.pods[u].failure for u in pod_uids if u in self.pods and self.pods[u].failure), None)

    def current(self, uid: str, pod_uids: Iterable[str]) -> Verdict:
        """The workload as it is now. ``pod_uids`` are its pods, of any revision."""
        workload = self.workloads.get(uid)
        uids = [u for u in pod_uids if u in self.pods]
        live = [self.pods[u] for u in uids if not self.pods[u].gone and not self.pods[u].deleting]
        if uid in self.pods:  # a standalone pod is its own workload
            return self._pod_verdict(self.pods[uid])
        if workload is None:
            return Verdict(Health.UNKNOWN, "NotObserved")
        if workload.gone:
            return Verdict(Health.UNKNOWN, "Removed")
        item = workload.item
        status, spec = item.get("status") or {}, item.get("spec") or {}
        if workload.kind == "Job":
            if _condition(status, "Failed").get("status") == "True":
                return Verdict(Health.UNHEALTHY, "JobFailed", True)
            if _condition(status, "Complete").get("status") == "True":
                return Verdict(Health.HEALTHY, "JobComplete", True)
        if _condition(status, "Progressing").get("reason") == "ProgressDeadlineExceeded":
            return Verdict(Health.UNHEALTHY, "ProgressDeadline", True)
        now = self.clock()
        complete = workload.kind != "Job" and self._complete(workload.kind, item, spec, status)
        for pod in live:
            found = self._active(pod)
            # a finished attempt is replaced (a Job retry, an evicted replica): not a failure by itself
            if found and not (found == "PodFailed" and (complete or workload.kind == "Job")):
                # probe failures may still clear, so they never end observation early
                settled = found != "ProbeFailure" and now - pod.failed_at >= FAILED_SECONDS
                return Verdict(Health.UNHEALTHY, found, settled)
        if workload.kind == "Job":
            return Verdict(Health.UNKNOWN, "JobRunning")
        running = [p for p in live if p.phase != "Failed"]
        if not (complete and all(p.ready for p in running)):
            workload.complete_since = None
            return Verdict(Health.UNKNOWN, "RolloutIncomplete")
        if workload.complete_since is None:
            workload.complete_since = now
        since = max((p.ready_since for p in running if p.ready_since is not None), default=workload.complete_since)
        if now - since < STABLE_SECONDS:
            return Verdict(Health.UNKNOWN, "NotStableYet")
        return Verdict(Health.HEALTHY, "Stable", True)

    def _pod_verdict(self, pod: _Pod) -> Verdict:
        now = self.clock()
        if pod.gone:
            return Verdict(Health.UNKNOWN, "Removed")
        if pod.phase == "Succeeded":
            return Verdict(Health.HEALTHY, "PodSucceeded", True)
        found = self._active(pod)
        if found:
            return Verdict(Health.UNHEALTHY, found, found != "ProbeFailure" and now - pod.failed_at >= FAILED_SECONDS)
        if pod.ready_since is not None and now - pod.ready_since >= STABLE_SECONDS:
            return Verdict(Health.HEALTHY, "Stable", True)
        return Verdict(Health.UNKNOWN, "NotStableYet" if pod.ready else "NotReady")

    @staticmethod
    def _complete(kind: str, item: dict[str, Any], spec: dict[str, Any], status: dict[str, Any]) -> bool:
        if _number(status.get("observedGeneration")) < _number(item["metadata"].get("generation")):
            return False
        if kind == "DaemonSet":
            wanted = _number(status.get("desiredNumberScheduled"))
            return (_number(status.get("numberReady")) == wanted == _number(status.get("updatedNumberScheduled"))
                    and not _number(status.get("numberUnavailable")))
        wanted = spec.get("replicas", 1)
        counted = [_number(status.get("replicas")), _number(status.get("readyReplicas"))]
        if kind == "Deployment":
            counted += [_number(status.get("updatedReplicas")), _number(status.get("availableReplicas"))]
        if kind == "StatefulSet" and status.get("updateRevision") != status.get("currentRevision"):
            counted.append(_number(status.get("updatedReplicas")))
        return all(count == wanted for count in counted)
