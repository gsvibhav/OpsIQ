"""Observer backend: works out what the command deploys, watches it and records it.

Scope comes from the command (or the user's override), attribution from
``attribution.engine``. Only attributed resources are stored. ``health`` judges them
and ``report`` explains what was stored.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..adapters.detect import Command, Unsupported, parse, target_hints
from ..adapters.manifests import Expected, ManifestError, kustomization_is_local, load_files, parse_documents
from ..adapters.preflight import PreflightFailed, helm_template, render
from ..attribution.engine import Assessment, Engine, Intent
from ..evidence import (
    Attribution,
    Confidence,
    ContainerRef,
    DeploymentIntent,
    EvidenceStatus,
    Gap,
    KubeEvent,
    ResourceChange,
    ResourceRef,
    RunStore,
    StoreUnavailable,
    WorkloadHealth,
    WorkloadStatus,
)
from ..health.evaluate import Tracker, Verdict
from ..k8s.client import Api
from ..k8s.errors import ApiError, Category
from ..k8s.logs import LogCollector
from ..k8s.watch import Watcher, read_json
from ..report.build import build_report
from ..security import sanitize_text
from . import convert
from .memory import watch_memory
from .protocol import Health, ObservationSpec, Summary
from .target import TargetError, resolve

DEFAULT_OUTPUT = "~/.opsiq/runs"
START_WAIT = 2.4  # inside the wrapper's start-up budget
SETTLE = 8.0  # minimum observation after a failed command, for rollback evidence
HEALTHY_SETTLE = 3.0  # minimum after a successful one, for late events
_WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "Job", "Pod", "ReplicaSet"}
_INCOMPLETE = {"auth_failed", "forbidden", "cluster_unreachable", "memory_limit", "namespace_limit",
               "manifests_too_complex"}
EVENT_BUFFER = 500
MAX_KNOWN = 5000
EVENT_SKEW = 5.0
MAX_NAMESPACES = 5


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _epoch(value: object) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


@dataclass
class _State:
    """What is held back about one resource until it is known to belong to this run."""

    ref: ResourceRef
    owners: tuple[ResourceRef, ...]
    seen_at: str
    status: WorkloadStatus | None = None
    pending: deque[Any] = field(default_factory=lambda: deque(maxlen=50))
    containers: list[tuple[ContainerRef, dict[str, bool]]] = field(default_factory=list)
    recorded: bool = False
    verdict: Assessment = Assessment(Confidence.UNATTRIBUTED, "NoLink")
    fingerprint: tuple[object, ...] = ()
    terminating: bool = False
    born: bool = False  # appeared after observation began
    deleted: bool = False


@dataclass(frozen=True)
class _Judged:
    state: _State
    attempted: Verdict
    current: Verdict
    rolled_back: bool


def _labels(selector: str) -> dict[str, str] | None:
    """Only plain equality: anything else is not applied to manifests."""
    found = {}
    for part in selector.split(","):
        key, eq, value = part.partition("=")
        value = value.removeprefix("=")
        if not eq or not key or key.endswith("!") or " " in part:
            return None
        found[key] = value
    return found


class KubeObservation:
    def __init__(self) -> None:
        self.run_id: str | None = None
        self.store: RunStore | None = None
        self.api: Api | None = None
        self.logs: LogCollector | None = None
        self.engine: Engine | None = None
        self.command: Command | None = None
        self.notes: list[str] = []
        self._unread: set[tuple[str, str, int]] = set()  # logs not requested
        self._include_logs = False
        self._show_excerpts = False
        self._refused: set[str] = set()  # namespaces where a watch was forbidden
        self._rendered_in: set[str] = set()  # namespaces the rendered objects are in
        self.watchers: list[Watcher] = []
        self._tasks: list[asyncio.Task[Any]] = []
        self._preflight: asyncio.Task[None] | None = None
        self._connected = asyncio.Event()
        self._namespaces: list[str] = []
        self._allowed: tuple[str, ...] = ()
        self._selector = ""
        self._exit_code = 0
        self._start_wall = time.time()
        self._command_started = False
        self._listing_initial = True
        self._states: dict[str, _State] = {}
        self._container_states: dict[tuple[str, str], tuple[object, ...]] = {}
        self._early: deque[tuple[str, KubeEvent]] = deque(maxlen=EVENT_BUFFER)
        self._event_counts: dict[str, int] = {}
        self._facts_only = False
        self.health = Tracker()

    # ------------------------------------------------------------------ lifecycle
    async def start(self, spec: ObservationSpec) -> None:
        try:
            await self._start(spec)
        finally:
            self._command_started = True  # the command runs as soon as this returns

    async def _start(self, spec: ObservationSpec) -> None:
        ready_by = time.monotonic() + START_WAIT  # one budget for reading and connecting
        by_selector = bool(spec.namespaces and spec.selector)
        unsupported = None
        try:
            self.command = parse(spec.argv)
        except Unsupported as exc:
            unsupported = exc.code
        command = self.command
        if command is None:
            assert unsupported
            self.notes.append(unsupported)
            if not by_selector:
                if unsupported == "unsupported_command":
                    self.notes.append("no_scope")
                return

        kubeconfig, context, default = spec.kubeconfig, spec.context, ""
        aimed = command or target_hints(spec.argv)
        if aimed:
            try:
                target = resolve(aimed, spec.kubeconfig, spec.context)
            except TargetError as exc:
                self.notes.append(exc.code)  # never observe a guessed target
                return
            kubeconfig, context, default = target.kubeconfig, target.context, target.namespace
            self.notes += target.notes

        intent = Intent(by_selector=by_selector)
        intended = [default] if command else list(spec.namespaces)
        preflight: list[str] | None = None
        skipped: str | None = None
        if command and command.tool == "helm":
            intent.tool, intent.release, intent.release_namespace = "helm", command.release, default
            intent.templates_reliable = command.templates_reliable
            if not command.templates_reliable:
                self.notes.append("templates_unverified")
            if not spec.preflight:
                skipped = "preflight_disabled"
            elif command.preflight_skip:
                sensitive = command.preflight_skip == "sensitive_values"
                skipped = "preflight_sensitive_values" if sensitive else "preflight_skipped"
            elif command.remote and not spec.preflight_remote:
                skipped = "preflight_remote"
            elif command.remote and command.credentials:
                skipped = "preflight_credentials"
            else:
                assert command.release and command.chart
                preflight = helm_template(command.executable, command.release, command.chart, default,
                                          command.preflight_args, upgrade=command.upgrade, kube_version=None)
        elif command:
            intent.tool = "kubectl"
            labels = None
            if command.selector and (labels := _labels(command.selector)) is None:
                self.notes.append("manifest_selector")
                if not by_selector:
                    return
            if command.kustomize:
                if not spec.preflight:
                    skipped = "preflight_disabled"
                else:
                    try:
                        if spec.preflight_remote or kustomization_is_local(command.kustomize):
                            preflight = [command.executable, "kustomize", command.kustomize]
                        else:
                            skipped = "preflight_remote"
                    except ManifestError as exc:
                        skipped = exc.code
                if skipped and not by_selector:
                    self.notes += [skipped, "no_workloads"]
                    return
            else:
                try:
                    objects, problems = await asyncio.wait_for(asyncio.to_thread(
                        self._read_manifests, command, default, labels, spec.stdin_manifest),
                        ready_by - time.monotonic())
                except asyncio.TimeoutError:
                    objects, problems = [], ["manifests_too_large"]
                self.notes += problems
                if not objects and not by_selector:
                    self.notes.append("no_workloads")
                    return
                intent.rendered(objects)
                intended = list(dict.fromkeys(e.namespace for e in objects)) or [default]

        if spec.namespaces:  # the user's override restricts what is read
            if command and not set(spec.namespaces) & set(intended) and not by_selector:
                self.notes.append("target_conflict")
                return
            intended = list(spec.namespaces)
            self._allowed = spec.namespaces
        if len(intended) > MAX_NAMESPACES:
            self.notes.append("namespace_limit")
        self._namespaces = intended[:MAX_NAMESPACES]
        self._selector = spec.selector if by_selector else ""
        self._facts_only = spec.facts_only
        self._include_logs = spec.include_logs and not spec.facts_only
        self._show_excerpts = spec.show_excerpts
        self.engine = Engine(intent)

        base = Path(os.path.expanduser(spec.output_dir or DEFAULT_OUTPUT))
        try:
            self.store = RunStore.create(base, facts_only=spec.facts_only, include_logs=self._include_logs)
        except StoreUnavailable:
            self.notes.append("output_unavailable")
            return
        self.run_id = self.store.path.name
        if skipped:
            self.notes.append(skipped)
            self._gap("preflight", "".join(p.title() for p in skipped.split("_")), status=EvidenceStatus.UNAVAILABLE)
        if "manifests_too_complex" in self.notes and skipped != "manifests_too_complex":
            self._gap("preflight", "ManifestsTooComplex", status=EvidenceStatus.UNAVAILABLE)
        if command:
            self._add_safely(lambda: DeploymentIntent(
                command.tool, command.verb, tuple(self._namespaces), now(), command.release))
        connect = asyncio.create_task(self._connect(kubeconfig, context))
        self._tasks.append(connect)
        if preflight:  # runs beside the command and never delays it
            self._preflight = asyncio.create_task(self._render(preflight, default))
            self._tasks.append(self._preflight)
        # Be watching before the command starts, but never hold it up for long.
        done, _ = await asyncio.wait({connect}, timeout=max(0.0, ready_by - time.monotonic()))
        if not done:
            self._gap("observer", "StartedLate")

    @staticmethod
    def _read_manifests(command: Command, namespace: str, labels: dict[str, str] | None,
                        stdin_text: str | None) -> tuple[list[Expected], list[str]]:
        texts, problems = load_files(command.files, command.recursive, stdin_text)
        found: list[Expected] = []
        for text in texts:
            try:
                found += parse_documents(text, namespace, labels)
            except ManifestError as exc:
                problems.append(exc.code)
        return found, list(dict.fromkeys(problems))

    async def _connect(self, kubeconfig: str | None, context: str | None) -> None:
        started = now()
        api = Api(kubeconfig, context, watch_connections=7 * MAX_NAMESPACES + 4)
        try:
            await api.connect()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - never include the message
            self.notes.append("auth_failed")
            self._gap("observer", "AuthenticationFailed", started=started)
            self._connected.set()
            return
        self.api = api
        assert self.store
        if self._include_logs:
            self.logs = LogCollector(api, self.store, now)
        watch_memory(self._memory_pressure_threadsafe(asyncio.get_running_loop()))
        self._connected.set()
        for namespace in list(self._namespaces):
            self._watch(namespace)
        await asyncio.gather(*(w.listed.wait() for w in self.watchers))
        self._listing_initial = False

    def _watch(self, namespace: str) -> None:
        api = self.api
        assert api
        kinds = [
            # workloads and pods first, so that events can be matched to them
            ("Pod", api.core.list_namespaced_pod, True),
            ("Deployment", api.apps.list_namespaced_deployment, True),
            ("ReplicaSet", api.apps.list_namespaced_replica_set, True),
            ("StatefulSet", api.apps.list_namespaced_stateful_set, True),
            ("DaemonSet", api.apps.list_namespaced_daemon_set, True),
            ("Job", api.batch.list_namespaced_job, True),
            ("Event", api.core.list_namespaced_event, False),  # events carry no labels
        ]
        for kind, call, selected in kinds:
            watcher = Watcher(api, kind, namespace, call, (self._selector or None) if selected else None,
                              self._object, self._watch_gap, now)
            self.watchers.append(watcher)
            self._tasks.append(asyncio.create_task(watcher.run()))

    async def _render(self, argv: list[str], namespace: str) -> None:
        """Learn the intended objects. Advisory: a failure only lowers confidence."""
        assert self.engine and self.command
        try:
            if self.command.tool == "helm" and (version := await self._server_version()):
                argv = [*argv, f"--kube-version={version}"]
            text = await render(argv)
            labels = _labels(self.command.selector) if self.command.selector else None
            objects = await asyncio.to_thread(parse_documents, text, namespace, labels)
        except PreflightFailed as exc:
            self._preflight_failed(exc.code)
            return
        except ManifestError as exc:
            complex_yaml = exc.code == "manifests_too_complex"
            self._preflight_failed(exc.code if complex_yaml else "preflight_failed")
            return
        except Exception:  # noqa: BLE001 - a traceback could quote rendered values
            self._preflight_failed("preflight_failed")
            return
        self.engine.intent.rendered(objects)
        self._rendered_in = {e.namespace for e in objects}
        for extra in dict.fromkeys(e.namespace for e in objects):
            allowed = not self._allowed or extra in self._allowed
            if extra not in self._namespaces and allowed and len(self._namespaces) < MAX_NAMESPACES:
                self._namespaces.append(extra)
                if self.api:
                    self._watch(extra)
        self._evaluate_all()

    def _preflight_failed(self, code: str) -> None:
        self.notes.append(code if code != "preflight_too_large" else "preflight_failed")
        self._gap("preflight", "".join(p.title() for p in code.split("_")), status=EvidenceStatus.UNAVAILABLE)

    async def _server_version(self) -> str | None:
        """So that charts which test cluster capabilities render as they will on this cluster."""
        try:
            await asyncio.wait_for(self._connected.wait(), 1.5)
            if not self.api:
                return None
            response = await asyncio.wait_for(self.api.open(self.api.version.get_code, total_timeout=2), 2)
            value = (await read_json(response)).get("gitVersion", "")
        except (ApiError, asyncio.TimeoutError):
            return None
        return value if re.fullmatch(r"v\d+\.\d+\.\d+[0-9A-Za-z.+-]{0,32}", value) else None

    async def command_finished(self, exit_code: int) -> None:
        self._exit_code = exit_code
        if self.engine:
            self.engine.command_failed = self.health.command_failed = exit_code != 0
            self.health.tick()
            self._evaluate_all()

    async def finish(self, budget: float) -> Summary:
        if self.store is None:
            return Summary(Health.UNKNOWN, tuple(self.notes))
        started = time.monotonic()
        deadline = started + max(0.0, budget - 2.0)  # leave time to write, close and report
        cap = max(0.0, budget - 2.5)
        settle = started + min(SETTLE if self._exit_code else HEALTHY_SETTLE, cap)
        unattributed_until = started + min(SETTLE, cap)  # objects can be slow to appear
        while time.monotonic() < deadline:
            self.health.tick()
            if time.monotonic() >= settle and self._done(time.monotonic() >= unattributed_until):
                break
            await asyncio.sleep(0.2)
        self.health.tick()
        self._evaluate_all()
        counts = self._counts()
        self._note_refusals()
        health = self._record_health()
        if self._exit_code and any(counts):
            self.notes.append("cause_unconfirmed")
            if not any(s.recorded and s.verdict.causal is Confidence.PROBABLE for s in self._states.values()):
                self.notes.append("failure_uncorroborated")
        await self._close()
        if counts[2]:
            self.notes.append("ambiguous_attribution")
        if not any(counts):
            self.notes.append("nothing_attributed")
        gaps = self.store.gaps
        # a refused log read is one permission, whichever pod met it first; health does not depend on logs
        if "forbidden" not in self.notes and any(
                g.source == "logs" and g.reason == Category.FORBIDDEN.value for g in gaps):
            self.notes.append("forbidden")
        # containers still running at the end are expected, and do not merit a warning of their own
        time_bound = ("OutsideTimeWindow", "TimeBoundaryUnverified", "MissingTimestamp")
        ordinary = ("ObservationEnded", "LogAvailabilityUnknown", "LogsDisabled", *time_bound)
        if any(g.source == "logs" and g.reason not in ordinary and self._ours(g.resource) for g in gaps):
            self.notes.append("log_gaps")
        if any(g.source == "logs" and g.reason in time_bound and self._ours(g.resource) for g in gaps):
            self.notes.append("log_time_unverified")
        if any(g.reason == "LogsDisabled" and self._ours(g.resource) for g in gaps):
            self.notes.append("logs_not_collected")
        if self.logs and self.logs.still_running:
            self.notes.append("still_running")
        if self.logs and self.logs.unknown:
            self.notes.append("log_availability_unknown")
        if any(g.source not in ("logs", "preflight") for g in gaps):
            self.notes.append("observation_gaps")
        closed = self.store.close()
        report: tuple[str, ...] = ()
        if closed:
            try:
                left = max(0.5, budget - (time.monotonic() - started))
                report = await asyncio.wait_for(asyncio.to_thread(
                    build_report, self.store, self._exit_code, health.value,
                    tuple(dict.fromkeys(self.notes)), self._show_excerpts), left)
            except Exception:  # noqa: BLE001 - the evidence stands without a report
                self.notes.append("report_failed")
        if not closed or self.store.degraded:
            self.notes.append("output_degraded")
        return Summary(health, tuple(dict.fromkeys(self.notes)), len(gaps), counts, report)

    def _counts(self) -> tuple[int, int, int]:
        """Attributed top-level workloads by confidence."""
        if not self.engine:
            return (0, 0, 0)
        found = [
            state.verdict.confidence for uid, state in self._states.items()
            if (node := self.engine.nodes.get(uid)) and self.engine.root(node) is node and state.recorded
        ]
        return (found.count(Confidence.MATCHED), found.count(Confidence.PROBABLE), found.count(Confidence.AMBIGUOUS))

    def _ours(self, resource: ResourceRef | None) -> bool:
        """False for a pod that turned out to belong to the previous revision."""
        if not (self.engine and resource and resource.uid in self.engine.nodes):
            return True
        return self.engine.verdict(resource.uid)[0] is not Confidence.UNATTRIBUTED

    # ------------------------------------------------------------------ health
    def _judged(self) -> list[_Judged]:
        """Every attributed top-level workload, as attempted and as it is now."""
        engine = self.engine
        if not engine:
            return []
        found = []
        for uid, state in self._states.items():
            node = engine.nodes.get(uid)
            if not (node and state.recorded and engine.root(node) is node):
                continue
            pods = [u for u in (uid, *engine.descendants(uid))
                    if (child := engine.nodes.get(u)) and child.kind == "Pod"]
            attempted_pods = [u for u in pods if not engine.nodes[u].preexisting
                              and engine.verdict(u)[0] is not Confidence.UNATTRIBUTED]
            current = self.health.current(uid, pods)
            rolled_back = engine.rolled_back(uid)
            attempted = current
            if rolled_back or current.reason == "Removed":
                past = self.health.past_failure(attempted_pods)
                attempted = (Verdict(Health.UNHEALTHY, past, True) if past
                             else Verdict(Health.UNKNOWN, "RolledBack" if rolled_back else "Removed"))
            found.append(_Judged(state, attempted, current, rolled_back))
        return found

    def _missing(self) -> bool:
        """Something the command was to create has not been seen."""
        intent = self.engine.intent if self.engine else None
        if not intent or not intent.objects:
            return False
        seen = {(s.ref.kind, s.ref.namespace, s.ref.name) for s in self._states.values() if s.recorded}
        return any(key[0] in _WORKLOAD_KINDS and not expected.hook and key not in seen
                   for key, expected in intent.objects.items())

    def _done(self, waited: bool) -> bool:
        """Whether waiting longer could not change what is reported."""
        if self.watchers and all(w.stopped for w in self.watchers):
            return True
        if self._still_changing():
            return False
        judged = self._judged()
        if not judged:
            return waited
        if self._exit_code:
            return True
        return not self._missing() and all(
            j.current.conclusive or j.current.reason in ("Removed", "NotObserved") for j in judged)

    def _note_refusals(self) -> None:
        """A refused watch makes the evidence incomplete, unless nothing of the command's could be there.

        ``apply -k`` watches the context's namespace before rendering shows where the objects go.
        If they all go elsewhere, the refusal stays a recorded gap and decides nothing.
        """
        refused = self._refused
        if self.command and self.command.tool == "kubectl" and self.command.kustomize and self._rendered_in:
            refused = refused & self._rendered_in
        if refused and "forbidden" not in self.notes:
            self.notes.append("forbidden")

    def _record_health(self) -> Health:
        judged = self._judged()
        for item in judged:
            self._add(WorkloadHealth(item.state.ref, now(), item.attempted.health.value, item.attempted.reason,
                                     item.current.health.value, item.current.reason, item.rolled_back,
                                     item.state.verdict.confidence))
        ours = [j for j in judged if j.state.verdict.confidence in (Confidence.MATCHED, Confidence.PROBABLE)]
        if any(j.attempted.health is Health.UNHEALTHY for j in ours):
            return Health.UNHEALTHY
        complete = ours and len(ours) == len(judged) and not self._missing() and not _INCOMPLETE & set(self.notes)
        if complete and all(j.attempted.health is Health.HEALTHY for j in ours):
            return Health.HEALTHY
        return Health.UNKNOWN

    def _still_changing(self) -> bool:
        if self._preflight and not self._preflight.done():
            return True
        if not self.watchers:
            return any(not t.done() for t in self._tasks)
        if all(w.stopped for w in self.watchers):
            return False
        terminating = any(s.terminating for s in self._states.values() if s.recorded and not s.deleted)
        return terminating or bool(self.logs and self.logs.busy)

    async def _close(self) -> None:
        if self.logs:
            await self.logs.close()
        for task in self._tasks:
            task.cancel()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(asyncio.gather(*self._tasks, return_exceptions=True), 2)
        if self.api:
            if self.api.reloads:
                self._gap("auth", "CredentialsReloaded", count=self.api.reloads)
            if self.api.refresh_failures:
                self._gap("auth", "RefreshFailed", count=self.api.refresh_failures)
            await self.api.close()

    # ------------------------------------------------------------------ pressure
    def _memory_pressure_threadsafe(self, loop: asyncio.AbstractEventLoop) -> Any:
        def signal() -> None:
            loop.call_soon_threadsafe(self._memory_pressure)

        return signal

    def _memory_pressure(self) -> None:
        self.notes.append("memory_limit")
        if self.logs:
            self.logs.stop_intake("MemoryLimit")

    # ------------------------------------------------------------------ records
    def _gap(self, source: str, reason: str, **kwargs: Any) -> None:
        if self.store:
            status = kwargs.pop("status", EvidenceStatus.INTERRUPTED)
            self.store.add_gap(Gap(source, status, reason, **kwargs))

    def _watch_gap(self, source: str, reason: str, kind: str, namespace: str, *, unavailable: bool = False,
                   **kwargs: Any) -> None:
        if reason == Category.FORBIDDEN.value:
            self._refused.add(namespace)  # judged when observation ends, once the targets are known
        elif reason == Category.UNAUTHORIZED.value:
            self.notes.append("auth_failed")
        elif reason == Category.CONNECTION.value and self._listing_initial:
            self.notes.append("cluster_unreachable")
        status = EvidenceStatus.UNAVAILABLE if unavailable else EvidenceStatus.INTERRUPTED
        self._gap(source, reason, status=status, resource=ResourceRef(kind, namespace, "all"), **kwargs)

    def _add(self, record: Any) -> None:
        assert self.store
        self.store.add(record)

    def _add_safely(self, make: Any) -> None:
        try:
            self._add(make())
        except (TypeError, ValueError):
            self._gap("observer", "InvalidRecord")

    def _object(self, kind: str, namespace: str, change: str, item: dict[str, Any]) -> None:
        try:
            if kind == "Event":
                self._event(namespace, change, item)
            else:
                self._resource(kind, namespace, change, item)
        except (KeyError, TypeError, ValueError, AttributeError):
            self._gap("observer", "UnreadableObject", resource=ResourceRef(kind, namespace, "all"))

    def _resource(self, kind: str, namespace: str, change: str, item: dict[str, Any]) -> None:
        assert self.engine
        metadata = item["metadata"]
        uid = metadata.get("uid") or f"{kind}/{namespace}/{metadata['name']}"
        if change == "DELETED":
            self.engine.deleted(uid)
            self.health.deleted(uid)
            state = self._states.get(uid)
            if state:
                state.deleted = True
                if state.recorded:
                    self._add(ResourceChange(state.ref, "deleted", now(), state.owners))
            if kind == "Pod" and self.logs:
                self.logs.pod_deleted(uid)
            return
        created = _epoch(metadata.get("creationTimestamp"))
        preexisting = created is not None and (
            created < self._start_wall - EVENT_SKEW
            or (change == "EXISTING" and not self._command_started and created <= self._start_wall + EVENT_SKEW)
        )
        node = self.engine.observe(kind, namespace, item, preexisting)
        if node is None:
            self._gap("observer", "ObjectLimit")
            return
        state = self._states.get(uid)
        if state is None:
            ref = convert.reference(kind, namespace, item)
            state = self._states[uid] = _State(ref, convert.owners(namespace, item), now(), born=change == "ADDED")
        self.health.observe(kind, uid, item, node.preexisting)
        record = convert.workload(kind, namespace, item, now())
        fingerprint = (record.phase, record.generation, record.observed_generation, record.desired, record.ready,
                       record.updated, record.available, record.failed, record.conditions)
        if state.fingerprint != fingerprint:
            state.fingerprint = fingerprint
            state.status = record
            state.pending.append(record)
        if kind == "Pod":
            self._pod(state, namespace, uid, item, node.preexisting)
        for affected in (uid, *self.engine.descendants(uid)):
            self._evaluate(affected)

    def _pod(self, state: _State, namespace: str, uid: str, item: dict[str, Any], preexisting: bool) -> None:
        containers = []
        for ref, status in convert.containers(item, namespace, preexisting):
            name, detail = convert.state_of(status)
            last_name, last = convert.state_of(status, "lastState")
            ready = bool(status.get("ready"))
            failed = name == "terminated" and detail.get("exitCode") != 0
            failing = failed or ref.restart_count > 0 or (name == "running" and not ready and not preexisting)

            key = (uid, ref.container)
            current = (name, detail.get("reason"), detail.get("exitCode"), ref.restart_count, ready)
            previous = self._container_states.get(key)
            if previous != current:
                self._container_states[key] = current
                restarted = previous is None or previous[3] != ref.restart_count
                if restarted and last_name == "terminated" and ref.restart_count > 0:
                    earlier = ContainerRef(ref.pod, ref.container, ref.restart_count - 1, ref.init,
                                           ref.image, ref.owners, preexisting)
                    state.pending.append(convert.transition(earlier, last_name, last, None, now()))
                state.pending.append(convert.transition(ref, name, detail, ready, now()))
            containers.append((ref, {
                "has_log": name in ("running", "terminated") or last_name == "terminated",
                "running": name == "running", "failing": failing, "preexisting": preexisting, "born": state.born,
            }))
        state.containers = containers
        state.terminating = bool(item["metadata"].get("deletionTimestamp"))

    def _evaluate_all(self) -> None:
        for uid in list(self._states):
            self._evaluate(uid)

    def _evaluate(self, uid: str) -> None:
        """Store what is now known to belong to the run; hold back everything else."""
        state = self._states.get(uid)
        if state is None or self.engine is None or self.store is None or self.store.closed:
            return
        verdict = self.engine.assess(uid)
        attributed = verdict.confidence is not Confidence.UNATTRIBUTED
        if attributed and not state.recorded:
            state.recorded = True
            self._add(ResourceChange(state.ref, "added", state.seen_at, state.owners))
            if state.deleted:
                self._add(ResourceChange(state.ref, "deleted", now(), state.owners))
            for early_uid, event in list(self._early):
                if early_uid == uid:
                    self._add(event)
        if state.recorded:
            if verdict != state.verdict:
                self._add(Attribution(state.ref, verdict.confidence, verdict.reason, now(), verdict.identity,
                                      verdict.revision, verdict.causal))
            if attributed:
                while state.pending:
                    self._add(state.pending.popleft())
        state.verdict = verdict
        if attributed and self.logs and not state.deleted:
            for ref, flags in state.containers:
                self.logs.container(ref, **flags)
        elif attributed and not self._include_logs and not state.deleted:
            for ref, flags in state.containers:
                key = (uid, ref.container, ref.restart_count)
                if flags["has_log"] and key not in self._unread:  # say which logs exist and were left alone
                    self._unread.add(key)
                    self.store.add_gap(Gap("logs", EvidenceStatus.UNAVAILABLE, "LogsDisabled",
                                           resource=ref.pod, container=ref.container))

    def _event(self, namespace: str, change: str, item: dict[str, Any]) -> None:
        if change == "DELETED":
            return
        series = item.get("series") or {}
        at = (series.get("lastObservedTime") or item.get("lastTimestamp") or item.get("eventTime")
              or item.get("firstTimestamp") or item["metadata"].get("creationTimestamp"))
        when = _epoch(at)
        if when is None or when < self._start_wall - EVENT_SKEW:
            return
        involved = item.get("involvedObject") or {}
        uid = involved.get("uid")
        if not uid:
            return
        count = convert.number(series.get("count")) or convert.number(item.get("count")) or 1
        self.health.event(uid, convert.code(item.get("reason"), "Other") or "Other", count)
        event_uid = item["metadata"]["uid"]
        if self._event_counts.get(event_uid) == count or len(self._event_counts) >= MAX_KNOWN:
            return
        self._event_counts[event_uid] = count
        message = item.get("message")
        record = KubeEvent(
            ResourceRef(convert.code(involved.get("kind"), "Other") or "Other", namespace, involved["name"], uid),
            convert.code(item.get("reason"), "Other") or "Other",
            convert.code(item.get("type"), "Other") or "Other",
            at,
            count,
            # sanitised before it is even buffered
            sanitize_text(message) if message and not self._facts_only else None,
        )
        state = self._states.get(uid)
        if state and state.recorded:
            self._add(record)
        else:
            self._early.append((uid, record))  # held until its object is attributed, else dropped


def create() -> KubeObservation:
    return KubeObservation()

