"""Evidence schema 1.1.

There are no free-form dictionaries: a field must be listed here to be stored, so
Secret, ConfigMap and environment values have nowhere to go. Free text must be
SafeText. Validation errors name the field and never include the value.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, fields
from enum import Enum
from typing import Any

from ..security import SafeText, has_token_format

SCHEMA_VERSION = "1.1"

_IDENTIFIER = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?")
_CODE = re.compile(r"[A-Za-z][A-Za-z0-9]{0,63}")
_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}")
_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)")


class Confidence(str, Enum):
    MATCHED = "matched"
    PROBABLE = "probable"
    AMBIGUOUS = "ambiguous"
    UNATTRIBUTED = "unattributed"


class EvidenceStatus(str, Enum):
    OBSERVED = "observed"
    INTERRUPTED = "interrupted"
    TRUNCATED = "truncated"
    UNAVAILABLE = "unavailable"
    UNKNOWN = "unknown"  # there is no telling whether evidence existed


def _text(owner: str, name: str, value: object, pattern: re.Pattern[str], optional: bool = False) -> None:
    if value is None and optional:
        return
    if not isinstance(value, str) or not pattern.fullmatch(value) or has_token_format(value):
        raise ValueError(f"{owner}.{name} is not a valid value")


def _is(owner: str, name: str, value: object, kind: type, optional: bool = False) -> None:
    if value is None and optional:
        return
    if type(value) is not kind:
        raise TypeError(f"{owner}.{name} must be {kind.__name__}")


@dataclass(frozen=True)
class ResourceRef:
    kind: str
    namespace: str
    name: str
    uid: str | None = None

    def __post_init__(self) -> None:
        _text("ResourceRef", "kind", self.kind, _CODE)
        _text("ResourceRef", "namespace", self.namespace, _IDENTIFIER)
        _text("ResourceRef", "name", self.name, _IDENTIFIER)
        _text("ResourceRef", "uid", self.uid, _IDENTIFIER, optional=True)


@dataclass(frozen=True)
class ContainerRef:
    pod: ResourceRef
    container: str
    restart_count: int = 0
    init: bool = False
    image: str | None = None
    owners: tuple[ResourceRef, ...] = ()
    preexisting: bool = False  # the pod existed before the command ran

    def __post_init__(self) -> None:
        _is("ContainerRef", "pod", self.pod, ResourceRef)
        _text("ContainerRef", "container", self.container, _IDENTIFIER)
        _is("ContainerRef", "restart_count", self.restart_count, int)
        _is("ContainerRef", "init", self.init, bool)
        _text("ContainerRef", "image", self.image, _IMAGE, optional=True)
        _is("ContainerRef", "preexisting", self.preexisting, bool)
        _is("ContainerRef", "owners", self.owners, tuple)
        for owner in self.owners:
            _is("ContainerRef", "owners", owner, ResourceRef)


@dataclass(frozen=True)
class LogLine:
    container: ContainerRef
    text: SafeText
    at: str | None = None
    previous: bool = False
    time_verified: bool = False  # known to be from the observation period, not merely stamped so

    def __post_init__(self) -> None:
        _is("LogLine", "container", self.container, ContainerRef)
        _is("LogLine", "text", self.text, SafeText)
        _text("LogLine", "at", self.at, _TIME, optional=True)
        _is("LogLine", "previous", self.previous, bool)
        _is("LogLine", "time_verified", self.time_verified, bool)


@dataclass(frozen=True)
class StateTransition:
    container: ContainerRef
    state: str
    at: str
    reason: str | None = None
    exit_code: int | None = None
    signal: int | None = None
    ready: bool | None = None

    def __post_init__(self) -> None:
        _is("StateTransition", "container", self.container, ContainerRef)
        _text("StateTransition", "state", self.state, _CODE)
        _text("StateTransition", "at", self.at, _TIME)
        _text("StateTransition", "reason", self.reason, _CODE, optional=True)
        _is("StateTransition", "exit_code", self.exit_code, int, optional=True)
        _is("StateTransition", "signal", self.signal, int, optional=True)
        _is("StateTransition", "ready", self.ready, bool, optional=True)


@dataclass(frozen=True)
class KubeEvent:
    resource: ResourceRef
    reason: str
    level: str
    at: str
    count: int = 1
    message: SafeText | None = None

    def __post_init__(self) -> None:
        _is("KubeEvent", "resource", self.resource, ResourceRef)
        _text("KubeEvent", "reason", self.reason, _CODE)
        _text("KubeEvent", "level", self.level, _CODE)
        _text("KubeEvent", "at", self.at, _TIME)
        _is("KubeEvent", "count", self.count, int)
        _is("KubeEvent", "message", self.message, SafeText, optional=True)


@dataclass(frozen=True)
class Gap:
    """A period or item for which evidence is missing or incomplete."""

    source: str
    status: EvidenceStatus
    reason: str
    resource: ResourceRef | None = None
    container: str | None = None
    started: str | None = None
    ended: str | None = None
    count: int = 1
    detail: SafeText | None = None

    def __post_init__(self) -> None:
        _text("Gap", "source", self.source, _CODE)
        _is("Gap", "status", self.status, EvidenceStatus)
        if self.status is EvidenceStatus.OBSERVED:
            raise ValueError("Gap.status is not a valid value")
        _text("Gap", "reason", self.reason, _CODE)
        _is("Gap", "resource", self.resource, ResourceRef, optional=True)
        _text("Gap", "container", self.container, _IDENTIFIER, optional=True)
        _text("Gap", "started", self.started, _TIME, optional=True)
        _text("Gap", "ended", self.ended, _TIME, optional=True)
        _is("Gap", "count", self.count, int)
        _is("Gap", "detail", self.detail, SafeText, optional=True)


@dataclass(frozen=True)
class Condition:
    type: str
    status: str
    reason: str | None = None

    def __post_init__(self) -> None:
        _text("Condition", "type", self.type, _CODE)
        _text("Condition", "status", self.status, _CODE)
        _text("Condition", "reason", self.reason, _CODE, optional=True)


@dataclass(frozen=True)
class WorkloadStatus:
    """Counters and condition codes of a pod or workload. Never its spec or messages."""

    resource: ResourceRef
    at: str
    phase: str | None = None
    generation: int | None = None
    observed_generation: int | None = None
    desired: int | None = None
    ready: int | None = None
    updated: int | None = None
    available: int | None = None
    failed: int | None = None
    conditions: tuple[Condition, ...] = ()

    def __post_init__(self) -> None:
        _is("WorkloadStatus", "resource", self.resource, ResourceRef)
        _text("WorkloadStatus", "at", self.at, _TIME)
        _text("WorkloadStatus", "phase", self.phase, _CODE, optional=True)
        for name in ("generation", "observed_generation", "desired", "ready", "updated", "available", "failed"):
            _is("WorkloadStatus", name, getattr(self, name), int, optional=True)
        _is("WorkloadStatus", "conditions", self.conditions, tuple)
        for condition in self.conditions:
            _is("WorkloadStatus", "conditions", condition, Condition)


@dataclass(frozen=True)
class ResourceChange:
    resource: ResourceRef
    change: str  # added or deleted
    at: str
    owners: tuple[ResourceRef, ...] = ()

    def __post_init__(self) -> None:
        _is("ResourceChange", "resource", self.resource, ResourceRef)
        _text("ResourceChange", "change", self.change, _CODE)
        _text("ResourceChange", "at", self.at, _TIME)
        _is("ResourceChange", "owners", self.owners, tuple)
        for owner in self.owners:
            _is("ResourceChange", "owners", owner, ResourceRef)


@dataclass(frozen=True)
class DeploymentIntent:
    """What the wrapped command was understood to do. No arguments or values."""

    tool: str
    verb: str
    namespaces: tuple[str, ...]
    at: str
    release: str | None = None

    def __post_init__(self) -> None:
        _text("DeploymentIntent", "tool", self.tool, _CODE)
        _text("DeploymentIntent", "verb", self.verb, _CODE)
        _is("DeploymentIntent", "namespaces", self.namespaces, tuple)
        for namespace in self.namespaces:
            _text("DeploymentIntent", "namespaces", namespace, _IDENTIFIER)
        _text("DeploymentIntent", "at", self.at, _TIME)
        _text("DeploymentIntent", "release", self.release, _IDENTIFIER, optional=True)


@dataclass(frozen=True)
class Attribution:
    """What links a resource to this run. The latest record for a resource holds.

    Four separate questions: ``identity`` (how the resource was recognised),
    ``revision`` (whether the live template is the one this run asked for),
    ``confidence`` (whether the change is this run's) and ``causal`` (whether the
    evidence explains this run's failure; ``None`` unless the command failed).
    ``causal`` is never ``matched``: nothing here confirms a root cause.
    """

    resource: ResourceRef
    confidence: Confidence
    reason: str
    at: str
    identity: str
    revision: str
    causal: Confidence | None = None

    def __post_init__(self) -> None:
        _is("Attribution", "resource", self.resource, ResourceRef)
        _is("Attribution", "confidence", self.confidence, Confidence)
        _text("Attribution", "reason", self.reason, _CODE)
        _text("Attribution", "at", self.at, _TIME)
        _text("Attribution", "identity", self.identity, _CODE)
        _text("Attribution", "revision", self.revision, _CODE)
        if self.causal is not None:
            _is("Attribution", "causal", self.causal, Confidence)
        if self.causal is Confidence.MATCHED:
            raise ValueError("Attribution.causal cannot be matched")


@dataclass(frozen=True)
class WorkloadHealth:
    """Health of one attributed workload when observation ended.

    ``attempted`` is the revision this run asked for; ``current`` is what the
    workload runs now. They differ after a rollback.
    """

    resource: ResourceRef
    at: str
    attempted: str  # healthy, unhealthy or unknown
    attempted_reason: str
    current: str
    current_reason: str
    rolled_back: bool
    confidence: Confidence

    def __post_init__(self) -> None:
        _is("WorkloadHealth", "resource", self.resource, ResourceRef)
        _text("WorkloadHealth", "at", self.at, _TIME)
        for name in ("attempted", "attempted_reason", "current", "current_reason"):
            _text("WorkloadHealth", name, getattr(self, name), _CODE)
        _is("WorkloadHealth", "rolled_back", self.rolled_back, bool)
        _is("WorkloadHealth", "confidence", self.confidence, Confidence)


def to_dict(value: Any) -> Any:
    if isinstance(value, SafeText):
        return str(value)
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, tuple):
        return [to_dict(v) for v in value]
    if isinstance(value, _MODELS):
        return {f.name: to_dict(getattr(value, f.name)) for f in fields(value)}
    return value


_MODELS = (ResourceRef, ContainerRef, LogLine, StateTransition, KubeEvent, Gap, Condition, WorkloadStatus,
           ResourceChange, DeploymentIntent, Attribution, WorkloadHealth)
