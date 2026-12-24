"""Raw API objects to evidence models. Only listed fields are ever read.

Specs are not copied: no environment values, volumes, annotations or commands.
Condition and termination messages are never read.
"""

from __future__ import annotations

import re
from typing import Any

from ..evidence import Condition, ContainerRef, ResourceRef, StateTransition, WorkloadStatus

_CODE = re.compile(r"[A-Za-z][A-Za-z0-9]{0,63}")
_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}")
MAX_CONDITIONS = 16
MAX_CONTAINERS = 64


def code(value: object, default: str | None = None) -> str | None:
    if value is None or value == "":
        return default
    return value if isinstance(value, str) and _CODE.fullmatch(value) else "Other"


def number(value: object) -> int | None:
    return value if type(value) is int else None


def reference(kind: str, namespace: str, item: dict[str, Any]) -> ResourceRef:
    metadata = item["metadata"]
    return ResourceRef(kind, namespace, metadata["name"], metadata.get("uid"))


def owners(namespace: str, item: dict[str, Any]) -> tuple[ResourceRef, ...]:
    found = []
    for owner in (item["metadata"].get("ownerReferences") or [])[:4]:
        kind = code(owner.get("kind"), "Other") or "Other"
        found.append(ResourceRef(kind, namespace, owner["name"], owner.get("uid")))
    return tuple(found)


def containers(pod: dict[str, Any], namespace: str, preexisting: bool) -> list[tuple[ContainerRef, dict[str, Any]]]:
    ref = reference("Pod", namespace, pod)
    owned = owners(namespace, pod)
    status = pod.get("status") or {}
    found = []
    for field, init in (("initContainerStatuses", True), ("containerStatuses", False),
                        ("ephemeralContainerStatuses", False)):
        for item in (status.get(field) or [])[:MAX_CONTAINERS]:
            image = item.get("image")
            image = image if isinstance(image, str) and _IMAGE.fullmatch(image) else None
            found.append((
                ContainerRef(ref, item["name"], number(item.get("restartCount")) or 0, init, image, owned, preexisting),
                item,
            ))
    return found


def state_of(status: dict[str, Any], which: str = "state") -> tuple[str, dict[str, Any]]:
    state = status.get(which) or {}
    for name in ("running", "terminated", "waiting"):
        if name in state:
            return name, state[name] or {}
    return "unknown", {}


def transition(ref: ContainerRef, name: str, detail: dict[str, Any], ready: bool | None, now: str) -> StateTransition:
    at = detail.get("finishedAt") or detail.get("startedAt") or now
    return StateTransition(
        ref, name, at,
        reason=code(detail.get("reason")),
        exit_code=number(detail.get("exitCode")),
        signal=number(detail.get("signal")),
        ready=ready,
    )


def workload(kind: str, namespace: str, item: dict[str, Any], now: str) -> WorkloadStatus:
    status = item.get("status") or {}
    spec = item.get("spec") or {}
    conditions = tuple(
        Condition(code(c.get("type"), "Other") or "Other", code(c.get("status"), "Unknown") or "Unknown",
                  code(c.get("reason")))
        for c in (status.get("conditions") or [])[:MAX_CONDITIONS]
    )
    desired = {"DaemonSet": status.get("desiredNumberScheduled"), "Job": spec.get("completions")}.get(
        kind, spec.get("replicas"))
    ready = {"DaemonSet": status.get("numberReady"), "Job": status.get("succeeded")}.get(
        kind, status.get("readyReplicas"))
    return WorkloadStatus(
        reference(kind, namespace, item),
        now,
        phase=code(status.get("phase")) if kind == "Pod" else None,
        generation=number(item["metadata"].get("generation")),
        observed_generation=number(status.get("observedGeneration")),
        desired=number(desired),
        ready=number(ready),
        updated=number(status.get("updatedReplicas") or status.get("updatedNumberScheduled")),
        available=number(status.get("availableReplicas") or status.get("numberAvailable")),
        failed=number(status.get("failed")) if kind == "Job" else None,
        conditions=conditions,
    )
