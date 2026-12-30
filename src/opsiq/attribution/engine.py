"""Decide which observed objects belong to this run.

matched      owner chain, changed during the run, template agrees with this run's manifest
probable     named by the manifest or by Helm release metadata, without that proof
ambiguous    something observed contradicts this run's manifest, or the command failed
             and nothing shows it changed anything
unattributed no link; nothing about it is stored

Names, labels or a shared namespace alone never attribute anything. This is a
heuristic: another process's actions cannot be seen, and two runs that render
identical templates cannot be told apart.

After a failed command a resource stays ``matched`` only if something observed
corroborates it: the change was rolled back, or a pod or Job of this revision
failed. Whether it explains the failure is answered separately and never better
than ``probable``.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from ..adapters.manifests import Expected
from ..evidence import Confidence
from .templates import containers_fingerprint, template_fingerprint

MAX_NODES = 5000
_OWNERS = {"ReplicaSet", "StatefulSet", "DaemonSet", "Job", "Deployment"}
UNREADY_IS_FAILURE = 15.0  # seconds; a healthy rollout passes through "not ready" quickly
_BAD_WAITING = {"CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "InvalidImageName",
                "CreateContainerError", "CreateContainerConfigError", "RunContainerError"}


@dataclass
class Intent:
    tool: str | None = None  # None: scope comes from the user's selector only
    release: str | None = None
    release_namespace: str | None = None
    objects: dict[tuple[str, str, str], Expected] | None = None  # None until rendered or read
    templates_reliable: bool = True
    by_selector: bool = False  # the server already filtered on the user's selector

    def rendered(self, expected: Iterable[Expected]) -> None:
        self.objects = {(e.kind, e.namespace, e.name): e for e in expected}


@dataclass
class Node:
    uid: str
    kind: str
    namespace: str
    name: str
    owner: tuple[str, str] | None = None  # (kind, uid) of the controller
    release: tuple[str, str] | None = None
    hook: bool = False
    instance: str | None = None
    preexisting: bool = False
    generation_changed: bool = False
    generation: int | None = None
    templates: list[str] = field(default_factory=list)  # distinct, in order of appearance
    containers: str = ""
    current: str = ""  # template as last seen
    failing: bool = False
    unready_since: float | None = None
    removed: bool = False  # created and deleted again while the command ran
    children: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class Assessment:
    confidence: Confidence
    reason: str
    identity: str = "None"  # Manifest, Release, Hook, Selector
    revision: str = "Unverified"  # Agrees, Differs, NotSeen
    causal: Confidence | None = None


def _failed_outright(item: dict[str, Any]) -> bool:
    if item["metadata"].get("deletionTimestamp"):
        return False  # containers killed by deletion say nothing
    status = item.get("status") or {}
    for entry in [*(status.get("initContainerStatuses") or []), *(status.get("containerStatuses") or [])]:
        state = entry.get("state") or {}
        if (entry.get("restartCount") or 0) > 0:
            return True
        if (state.get("terminated") or {}).get("exitCode", 0) != 0:
            return True
        if (state.get("waiting") or {}).get("reason") in _BAD_WAITING:
            return True
    return False


def _unready(item: dict[str, Any]) -> bool:
    status = item.get("status") or {}
    if item["metadata"].get("deletionTimestamp") or status.get("phase") == "Succeeded":
        return False
    return not any(c.get("type") == "Ready" and c.get("status") == "True" for c in status.get("conditions") or [])


Verdict = tuple[Confidence, str]
_NONE: Verdict = (Confidence.UNATTRIBUTED, "NoLink")


class Engine:
    def __init__(self, intent: Intent, clock: Callable[[], float] = time.monotonic) -> None:
        self.intent = intent
        self.clock = clock
        self.nodes: dict[str, Node] = {}
        self.command_failed: bool | None = None  # None while it runs
        self._owned: dict[str, set[str]] = {}  # owner uid -> children, whichever was seen first

    def observe(self, kind: str, namespace: str, item: dict[str, Any], preexisting: bool) -> Node | None:
        metadata = item["metadata"]
        uid = metadata.get("uid") or f"{kind}/{namespace}/{metadata['name']}"
        node = self.nodes.get(uid)
        if node is None:
            if len(self.nodes) >= MAX_NODES:
                return None
            node = self.nodes[uid] = Node(uid, kind, namespace, metadata["name"], preexisting=preexisting)
            node.children = self._owned.setdefault(uid, set())
            node.generation = metadata.get("generation")
        annotations = metadata.get("annotations") or {}
        labels = metadata.get("labels") or {}
        release = annotations.get("meta.helm.sh/release-name")
        if release:
            node.release = (release, annotations.get("meta.helm.sh/release-namespace") or namespace)
        node.hook = node.hook or "helm.sh/hook" in annotations
        node.instance = labels.get("app.kubernetes.io/instance")
        if metadata.get("generation") != node.generation:
            node.generation_changed = True
        for owner in metadata.get("ownerReferences") or []:
            if owner.get("controller") and owner.get("uid"):
                node.owner = (str(owner.get("kind")), owner["uid"])
                self._owned.setdefault(owner["uid"], set()).add(uid)
        spec = item if kind == "Pod" else ((item.get("spec") or {}).get("template"))
        if spec:
            node.containers = containers_fingerprint(spec.get("spec") or {})
            fingerprint = node.containers if kind == "Pod" else template_fingerprint(spec)
            if fingerprint not in node.templates and len(node.templates) < 8:
                node.templates.append(fingerprint)
            node.current = fingerprint
        if kind == "Pod":
            node.failing = node.failing or _failed_outright(item)
            if not _unready(item):
                self._settle(node)
                node.unready_since = None
            elif node.unready_since is None:
                node.unready_since = self.clock()
        elif kind == "Job" and (item.get("status") or {}).get("failed"):
            node.failing = True
        return node

    def deleted(self, uid: str) -> None:
        node = self.nodes.get(uid)
        if node is None:
            return
        self._settle(node)
        node.unready_since = None
        if self.command_failed is None and not node.preexisting and not node.hook:
            node.removed = True

    def _settle(self, node: Node) -> None:
        if node.unready_since is not None and self.clock() - node.unready_since >= UNREADY_IS_FAILURE:
            node.failing = True

    def _corroboration(self, root: Node) -> tuple[bool, bool]:
        """(failure seen in this revision, change rolled back)."""
        failing = False
        for uid in (root.uid, *self.descendants(root.uid)):
            node = self.nodes.get(uid)
            if node is None or node.preexisting and node.kind == "Pod":
                continue
            if self._identified(uid)[0] in (Confidence.MATCHED, Confidence.PROBABLE):
                self._settle(node)
                failing = failing or node.failing
        back = root.removed or (root.preexisting and len(root.templates) > 1 and root.current == root.templates[0])
        return failing, back and not root.hook

    def rolled_back(self, uid: str) -> bool:
        """Whether this workload's change was seen to be undone."""
        node = self.nodes.get(uid)
        return node is not None and self._corroboration(node)[1]

    def assess(self, uid: str) -> Assessment:
        confidence, reason = self._identified(uid)
        node = self.nodes.get(uid)
        root = self.root(node) if node else None
        if root is None or confidence is Confidence.UNATTRIBUTED:
            return Assessment(confidence, reason)
        expected = self._expected(root)
        identity = "Manifest" if expected else "Release" if root.release else "Hook" if root.hook else "Selector"
        revision = "Unverified"
        if expected and self.intent.templates_reliable and root.templates:
            wanted = expected.containers if root.kind == "Pod" else expected.template
            baseline = root.templates[0] if root.preexisting else None
            if any(t not in (wanted, baseline) for t in root.templates) or reason == "OtherTemplate":
                revision = "Differs"
            else:
                revision = "Agrees" if wanted in root.templates else "NotSeen"
        causal = None
        if self.command_failed:
            failing, back = self._corroboration(root)
            causal = Confidence.PROBABLE if failing and confidence is not Confidence.AMBIGUOUS else Confidence.AMBIGUOUS
            if confidence is Confidence.MATCHED and not (failing or back):
                confidence, reason = Confidence.PROBABLE, "FailureUncorroborated"
        return Assessment(confidence, reason, identity, revision, causal)

    def verdict(self, uid: str) -> Verdict:
        found = self.assess(uid)
        return found.confidence, found.reason

    def descendants(self, uid: str) -> list[str]:
        found, stack = [], [uid]
        while stack:
            node = self.nodes.get(stack.pop())
            if node:
                for child in node.children:
                    if child not in found:
                        found.append(child)
                        stack.append(child)
        return found

    def root(self, node: Node) -> Node | None:
        """The top controller, or None while an owner has not been seen yet."""
        for _ in range(5):
            if not node.owner or node.owner[0] not in _OWNERS:
                return node
            parent = self.nodes.get(node.owner[1])
            if parent is None:
                return None
            node = parent
        return node

    def _identified(self, uid: str) -> Verdict:
        node = self.nodes.get(uid)
        if node is None:
            return _NONE
        root = self.root(node)
        if root is None:
            return Confidence.UNATTRIBUTED, "OwnerUnknown"
        workload = self._workload(root)
        if node is root or workload[0] in (Confidence.UNATTRIBUTED, Confidence.AMBIGUOUS):
            return workload
        expected = self._expected(root)
        if expected is None or not self.intent.templates_reliable:
            return workload
        owner = self.nodes.get(node.owner[1]) if node.owner else None
        if root.kind == "Deployment":
            replica_set = node if node.kind == "ReplicaSet" else owner
            if replica_set is None:
                return workload
            if expected.template in replica_set.templates:
                return workload
            if replica_set.preexisting:
                return Confidence.UNATTRIBUTED, "PreviousRevision"
            return Confidence.AMBIGUOUS, "OtherTemplate"
        if node.containers and node.containers != expected.containers:
            if node.preexisting:
                return Confidence.UNATTRIBUTED, "PreviousRevision"
            return Confidence.AMBIGUOUS, "OtherTemplate"
        return workload

    def _expected(self, node: Node) -> Expected | None:
        objects = self.intent.objects
        return objects.get((node.kind, node.namespace, node.name)) if objects else None

    def _workload(self, node: Node) -> Verdict:
        intent = self.intent
        if intent.tool is None:
            return (Confidence.PROBABLE, "UserSelector") if intent.by_selector else _NONE
        helm = intent.tool == "helm"
        ours = helm and node.release == (intent.release, intent.release_namespace)
        if helm and node.release and not ours:
            return Confidence.UNATTRIBUTED, "OtherRelease"
        expected = self._expected(node)
        floor: Verdict = (Confidence.PROBABLE, "UserSelector") if intent.by_selector else _NONE

        if expected is None:
            if helm and ours:
                if intent.objects is not None and intent.templates_reliable and not node.preexisting:
                    return Confidence.AMBIGUOUS, "NotInManifest"
                return Confidence.PROBABLE, "ReleaseMetadata"
            if (helm and node.hook and not node.preexisting and node.instance == intent.release
                    and node.namespace == intent.release_namespace):
                return Confidence.PROBABLE, "HookMetadata"
            return floor

        if helm and not (ours or expected.hook or node.hook):
            return floor  # an object of that name which this release does not own
        if not intent.templates_reliable:
            return Confidence.PROBABLE, "ManifestIdentity"
        wanted = expected.containers if node.kind == "Pod" else expected.template
        if not node.templates:
            return Confidence.PROBABLE, "ManifestIdentity"
        # what was there before the run is its starting point; anything else that is not ours is a conflict
        baseline = node.templates[0] if node.preexisting else None
        if any(t not in (wanted, baseline) for t in node.templates):
            return Confidence.AMBIGUOUS, "TemplateConflict"
        if wanted in node.templates:
            changed = not node.preexisting or node.generation_changed or len(node.templates) > 1
            if not changed:
                if self.command_failed:
                    return Confidence.AMBIGUOUS, "NoMatchingChange"
                return Confidence.PROBABLE, "Unchanged"
            return Confidence.MATCHED, "TemplateAgrees"
        if self.command_failed is None:
            return Confidence.UNATTRIBUTED, "NotYetChanged"
        if self.command_failed:
            return Confidence.AMBIGUOUS, "NoMatchingChange"
        return Confidence.PROBABLE, "ManifestIdentity"
