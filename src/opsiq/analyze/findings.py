"""Deterministic classification of failures and the evidence that goes with each.

A pure function of the stored evidence, so it can be rerun on any run directory.
Facts are built only from codes, counts, names and times. Text written by the
application or the cluster is kept apart in ``messages`` and ``logs``, because it
is untrusted. Nothing here is a confirmed root cause.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_PODS = 5
MAX_MESSAGES = 3
MAX_GROUPS = 3
MAX_GROUP_LINES = 8
MAX_LOG_LINES = 20_000  # per container instance that a finding points at

# order is priority: what stops a container starting comes before what follows from it
RULES: dict[str, tuple[str, str]] = {
    "ImagePull": ("Container image could not be pulled",
                  "The image name, tag or registry access is the likely problem. No application code ran."),
    "ContainerConfig": ("Container could not be created",
                        "The pod refers to something the kubelet could not provide or run, such as a missing "
                        "key or an invalid command."),
    "Unschedulable": ("Pod could not be scheduled",
                      "No node satisfied the pod's requests or constraints. No application code ran."),
    "VolumeMount": ("Volume could not be mounted",
                    "A volume the pod needs, such as a claim, ConfigMap or Secret, was not available."),
    "InitFailure": ("Init container failed",
                    "A start-up step failed, so the application containers were not started."),
    "OOMKilled": ("Container was killed for exceeding its memory limit",
                  "The memory limit is too low for the work, or the application's memory use grew."),
    "CrashLoop": ("Container keeps exiting and being restarted",
                  "The application process ends soon after it starts. Its log lines are the most likely place "
                  "to find why."),
    "ContainerExit": ("Container exited with an error",
                      "The application process ended with a failure. Its log lines are the most likely place "
                      "to find why."),
    "JobFailed": ("Job failed", "A job, possibly a release hook, did not complete."),
    "ProbeFailure": ("Probe kept failing",
                     "The container ran but did not pass its probe. Errors it logged over the same period may "
                     "explain why; that link rests on timing and is not proven."),
    "PodFailed": ("Pod failed", "The pod ended in the Failed phase."),
    "ProgressDeadline": ("Rollout exceeded its progress deadline",
                         "The new revision did not become available in the time the Deployment allows."),
}
_CONFIG = {"CreateContainerConfigError", "CreateContainerError", "RunContainerError"}
_IMAGE = {"ImagePullBackOff", "ErrImagePull", "InvalidImageName"}
_ERROR = re.compile(
    r"\b(?:error|fatal|panic|exception|fail(?:ed|ure)?|denied|refused|timed out|timeout|unhandled|traceback)\b"
    r"|(?<=[A-Za-z])(?:Error|Exception)\b", re.IGNORECASE)
_BENIGN = re.compile(r"\b(?:INFO|DEBUG|TRACE)\b")
_STACK = re.compile(r"^\s+(?:at |File |\.\.\. |\S)|^Caused by|^goroutine |^\s*---")
_STAMP = re.compile(r"^\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:\d\d) ")


@dataclass
class Excerpt:
    namespace: str
    pod: str
    pod_uid: str | None
    container: str
    restart_count: int  # the container instance these lines came from
    lines: list[str]
    occurrences: int
    first_at: str | None
    last_at: str | None
    time_verified: bool  # that instance began during the observation


@dataclass
class Finding:
    code: str
    title: str
    inference: str
    kind: str
    namespace: str
    name: str  # the top-level workload
    container: str | None
    pods: list[str] = field(default_factory=list)  # names, for display
    pod_ids: list[str] = field(default_factory=list)  # identity: UID, else kind/namespace/name
    first_at: str | None = None
    last_at: str | None = None
    run_confidence: str = "probable"
    causal: str | None = None
    facts: list[str] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)
    logs: list[Excerpt] = field(default_factory=list)


@dataclass
class Evidence:
    intent: dict[str, Any] | None = None
    health: list[dict[str, Any]] = field(default_factory=list)
    gaps: list[dict[str, Any]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    attribution: dict[str, dict[str, Any]] = field(default_factory=dict)
    logs_collected: bool = True
    facts_only: bool = False


def read_lines(path: Path) -> Iterator[dict[str, Any]]:
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict):
                    yield item
    except OSError:
        return


def _key(ref: dict[str, Any]) -> str:
    return str(ref.get("uid") or f"{ref.get('kind')}/{ref.get('namespace')}/{ref.get('name')}")


class _Collector:
    def __init__(self, records: Callable[[], Iterable[dict[str, Any]]]) -> None:
        self.records = records  # read again for each pass: the file is never held in memory
        self.refs: dict[str, dict[str, Any]] = {}
        self.owner: dict[str, str] = {}
        self.deleted: set[str] = set()
        self.killed: set[str] = set()
        self.evidence = Evidence()
        self.found: dict[tuple[str, str, str | None], Finding] = {}
        for record in records():
            kind = record.get("type")
            if kind == "DeploymentIntent":
                self.evidence.intent = record
            elif kind == "ResourceChange":
                ref = record["resource"]
                self.refs[_key(ref)] = ref
                if record["owners"]:
                    self.owner[_key(ref)] = _key(record["owners"][0])
                if record["change"] == "deleted":
                    self.deleted.add(_key(ref))
            elif kind == "Attribution":
                self.evidence.attribution[_key(record["resource"])] = record
            elif kind == "WorkloadHealth":
                self.evidence.health.append(record)
            elif kind == "KubeEvent" and record["reason"] == "Killing":
                self.killed.add(_key(record["resource"]))

    def root(self, uid: str) -> str:
        for _ in range(5):
            parent = self.owner.get(uid)
            if parent is None or parent not in self.refs:
                return uid
            uid = parent
        return uid

    def add(self, code: str, ref: dict[str, Any], container: str | None, at: str | None,
            fact: str, message: str | None = None) -> None:
        uid = _key(ref)
        root = self.root(uid)
        top = self.refs.get(root, ref)
        key = (code, root, container)
        finding = self.found.get(key)
        if finding is None:
            title, inference = RULES[code]
            link = self.evidence.attribution.get(root) or self.evidence.attribution.get(uid) or {}
            finding = self.found[key] = Finding(
                code, title, inference, top["kind"], top["namespace"], top["name"], container,
                run_confidence=link.get("confidence", "probable"), causal=link.get("causal"))
        if ref.get("kind") == "Pod" and uid not in finding.pod_ids:
            finding.pod_ids.append(uid)
            if ref["name"] not in finding.pods:
                finding.pods.append(ref["name"])
        self.seen(finding, at)
        if fact not in finding.facts and len(finding.facts) < 8:
            finding.facts.append(fact)
        if message and message not in finding.messages and len(finding.messages) < MAX_MESSAGES:
            finding.messages.append(message)

    @staticmethod
    def seen(finding: Finding, at: str | None) -> None:
        if at:
            finding.first_at = min(finding.first_at or at, at)
            finding.last_at = max(finding.last_at or at, at)

    # ------------------------------------------------------------------ rules
    def transitions(self) -> None:
        for record in self.records():
            if record.get("type") != "StateTransition":
                continue
            ref = record["container"]["pod"]
            name, restarts = record["container"]["container"], record["container"]["restart_count"]
            state, reason, code = record["state"], record["reason"], record["exit_code"]
            at, pod = record["at"], ref["name"]
            if state == "waiting" and reason in _IMAGE:
                self.add("ImagePull", ref, name, at, f"pod {pod}: container {name} waiting, {reason}")
            elif state == "waiting" and reason in _CONFIG:
                self.add("ContainerConfig", ref, name, at, f"pod {pod}: container {name} waiting, {reason}")
            elif state == "waiting" and reason == "CrashLoopBackOff":
                self.add("CrashLoop", ref, name, at, f"pod {pod}: container {name} in CrashLoopBackOff")
            elif state == "terminated" and code not in (None, 0):
                uid = _key(ref)
                # a container stopped because its pod was removed did not fail
                if code in (137, 143) and reason != "OOMKilled" and not restarts and (
                        uid in self.killed or uid in self.deleted):
                    continue
                fact = f"pod {pod}: container {name} exited with code {code} ({reason}), restart {restarts}"
                if reason == "OOMKilled":
                    self.add("OOMKilled", ref, name, at, fact)
                elif record["container"]["init"]:
                    self.add("InitFailure", ref, name, at, fact)
                else:
                    self.add("CrashLoop" if restarts >= 1 else "ContainerExit", ref, name, at, fact)

    def events(self) -> None:
        # the latest count of each event is the one that holds
        latest: dict[tuple[str, str, str], dict[str, Any]] = {}
        earliest: dict[tuple[str, str, str], str] = {}
        for record in self.records():
            if record.get("type") == "KubeEvent":
                key = (_key(record["resource"]), record["reason"], str(record["message"]))
                latest[key] = record
                earliest[key] = min(earliest.get(key, record["at"]), record["at"])
        for key, record in latest.items():
            reason = key[1]
            ref, count, at, message = record["resource"], record["count"], record["at"], record["message"]
            times = f"{count} time{'s' if count != 1 else ''}"
            pod = ref["name"]
            if reason == "Unhealthy":
                probe = next((p for p in ("Readiness", "Liveness", "Startup")
                              if message and message.startswith(p)), "A")
                self.add("ProbeFailure", ref, None, at, f"pod {pod}: {probe.lower()} probe failed {times}", message)
                self.seen(self.found[("ProbeFailure", self.root(_key(ref)), None)], earliest[key])
            elif reason == "FailedScheduling":
                self.add("Unschedulable", ref, None, at, f"pod {pod}: scheduling failed {times}", message)
            elif reason in ("FailedMount", "FailedAttachVolume"):
                self.add("VolumeMount", ref, None, at, f"pod {pod}: {reason} {times}", message)
            elif reason == "BackOff":
                for finding in self.found.values():
                    if _key(ref) in finding.pod_ids and finding.code in ("CrashLoop", "ImagePull", "ContainerExit"):
                        fact = f"pod {pod}: kubelet backed off restarting or pulling"
                        if fact not in finding.facts and len(finding.facts) < 8:
                            finding.facts.append(fact)

    def statuses(self) -> None:
        for record in self.records():
            if record.get("type") != "WorkloadStatus":
                continue
            ref, at = record["resource"], record["at"]
            for condition in record["conditions"]:
                kind, status, reason = condition["type"], condition["status"], condition["reason"]
                if kind == "Progressing" and reason == "ProgressDeadlineExceeded":
                    self.add("ProgressDeadline", ref, None, at,
                             f"{ref['kind']} {ref['name']}: Progressing={status}, {reason}")
                elif ref["kind"] == "Job" and kind == "Failed" and status == "True":
                    self.add("JobFailed", ref, None, at, f"Job {ref['name']}: Failed, {reason}")
                elif ref["kind"] == "Pod" and kind == "PodScheduled" and reason == "Unschedulable":
                    self.add("Unschedulable", ref, None, at, f"pod {ref['name']}: PodScheduled=False, {reason}")
            if ref["kind"] == "Pod" and record["phase"] == "Failed" and _key(ref) not in self.deleted | self.killed:
                if not any(_key(ref) in f.pod_ids for f in self.found.values()):
                    self.add("PodFailed", ref, None, at, f"pod {ref['name']}: phase Failed")

    def settle(self) -> None:
        """Merge overlapping findings and drop noise from workloads that ended healthy."""
        healthy = {_key(h["resource"]) for h in self.evidence.health
                   if h["attempted"] == "healthy" and h["current"] == "healthy"}
        for key, finding in list(self.found.items()):
            code, root, container = key
            if code == "ContainerExit" and ("CrashLoop", root, container) in self.found:
                del self.found[key]
            elif code == "CrashLoop" and ("OOMKilled", root, container) in self.found:
                del self.found[key]
            elif code == "CrashLoop" and ("InitFailure", root, container) in self.found:
                del self.found[key]
            elif root in healthy:
                if code in ("CrashLoop", "ContainerExit", "OOMKilled", "InitFailure"):
                    finding.facts.append("the workload was healthy when observation ended")
                    finding.title += " (recovered)"
                else:
                    del self.found[key]  # for example probe failures while starting


def excerpts(run: Path, findings: list[Finding]) -> None:
    """Attach the application's own error lines from the pods each finding names.

    A source is one container instance: pod UID in its namespace, container and
    restart count. Lines of different instances are never grouped or counted
    together, and equal names elsewhere are different pods.
    """
    wanted: dict[tuple[str, str, int], list[tuple[str | None, str]]] = {}
    pods = {pod for f in findings for pod in f.pod_ids[:MAX_PODS]}
    names: dict[str, tuple[str, str, str | None]] = {}
    unverified: set[tuple[str, str, int]] = set()
    for path in sorted((run / "logs").glob("*.jsonl")):
        for item in read_lines(path):
            container = item.get("container") or {}
            ref = container.get("pod") or {}
            pod = _key(ref)
            if pod not in pods:
                break  # one file holds one container instance
            key = (pod, container["container"], container["restart_count"])
            names[pod] = (ref["namespace"], ref["name"], ref.get("uid"))
            if not item.get("time_verified"):
                unverified.add(key)
            lines = wanted.setdefault(key, [])
            if len(lines) < MAX_LOG_LINES:
                lines.append((item.get("at"), _STAMP.sub("", item.get("text", ""))))
    groups = {key: _error_groups(sorted(lines, key=lambda line: line[0] or "")) for key, lines in wanted.items()}
    order = sorted(groups, key=lambda k: (names[k[0]][1], k[0], k[1], -k[2]))  # newest instance first
    for finding in findings:
        if finding.code in ("ImagePull", "Unschedulable", "VolumeMount", "ContainerConfig"):
            continue  # the application did not run
        sources = [key for key in order
                   if key[0] in finding.pod_ids[:MAX_PODS] and names[key[0]][0] == finding.namespace
                   and finding.container in (None, key[1])]
        # one message from each instance before a second from any
        for rank in range(MAX_GROUPS):
            for key in sources:
                if rank < len(groups[key]) and len(finding.logs) < MAX_GROUPS:
                    namespace, name, uid = names[key[0]]
                    block, times, first, last = groups[key][rank]
                    finding.logs.append(Excerpt(namespace, name, uid, key[1], key[2], block, times, first, last,
                                                key not in unverified))


def _error_groups(lines: list[tuple[str | None, str]]) -> list[tuple[list[str], int, str | None, str | None]]:
    """Distinct error messages with their stack lines, most useful first; else the last few lines."""
    seen: dict[str, tuple[list[str], int, str | None, str | None]] = {}
    index = 0
    while index < len(lines):
        at, text = lines[index]
        index += 1
        if not _ERROR.search(text) or _BENIGN.search(text) or text[:1].isspace():
            continue
        block = [text]
        while index < len(lines) and len(block) < MAX_GROUP_LINES and _STACK.match(lines[index][1]):
            block.append(lines[index][1])
            index += 1
        key = re.sub(r"\d+", "#", "\n".join(block))
        old = seen.get(key)
        seen[key] = (old[0], old[1] + 1, old[2], at) if old else (block, 1, at, at)
    if seen:
        return list(seen.values())[:MAX_GROUPS]
    tail = [text for _, text in lines[-5:]]
    return [(tail, 1, lines[-len(tail)][0], lines[-1][0])] if tail else []


def analyse(run: Path) -> Evidence:
    collector = _Collector(lambda: read_lines(run / "records.jsonl"))
    collector.transitions()
    collector.statuses()
    collector.events()
    collector.settle()
    evidence = collector.evidence
    order = list(RULES)
    evidence.findings = sorted(collector.found.values(),
                               key=lambda f: (order.index(f.code), f.namespace, f.name, f.container or ""))
    excerpts(run, evidence.findings)
    evidence.gaps = list(read_lines(run / "gaps.jsonl"))
    try:
        manifest = json.loads((run / "manifest.json").read_text())
        evidence.gaps = manifest["gaps"]  # the final list, with counts
        evidence.facts_only = manifest["facts_only"]
        evidence.logs_collected = manifest.get("logs_collected", not evidence.facts_only)
    except (OSError, ValueError, KeyError):
        pass
    return evidence
