"""Read manifests to learn which objects a command means to create or change.

Documents are parsed in memory and reduced to identities and fingerprints at once.
Secrets and ConfigMaps are dropped without being looked into.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import yaml

from ..attribution.templates import containers_fingerprint, template_fingerprint
from ..security import yamlsafe

WORKLOADS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "Pod"}
MAX_FILES = 500
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024
MAX_OBJECTS = 2000
_SUFFIXES = (".yaml", ".yml", ".json")


@dataclass(frozen=True)
class Expected:
    kind: str
    namespace: str
    name: str
    template: str
    containers: str
    hook: bool = False


class ManifestError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def parse_documents(text: str, default_namespace: str, labels: dict[str, str] | None = None) -> list[Expected]:
    """``labels`` restricts the result the way ``kubectl apply -l`` restricts what is applied."""
    try:
        documents = yamlsafe.load_all(text)
    except yamlsafe.UnsafeYaml:
        raise ManifestError("manifests_too_complex") from None
    except (yaml.YAMLError, RecursionError, ValueError):
        raise ManifestError("manifests_unreadable") from None
    found: list[Expected] = []
    pending: list[Any] = documents[::-1]
    seen = 0
    while pending:
        item = pending.pop()
        seen += 1
        if seen > MAX_OBJECTS:
            raise ManifestError("manifests_too_large")
        if not isinstance(item, dict):
            continue
        kind = item.get("kind")
        if isinstance(kind, str) and kind.endswith("List") and isinstance(item.get("items"), list):
            pending += item["items"][::-1]
            continue
        if kind not in WORKLOADS:
            continue
        try:
            metadata = item["metadata"]
            if labels and any((metadata.get("labels") or {}).get(k) != v for k, v in labels.items()):
                continue
            template = item if kind == "Pod" else item["spec"]["template"]
            found.append(Expected(
                kind,
                str(metadata.get("namespace") or default_namespace),
                str(metadata["name"]),
                template_fingerprint(template),
                containers_fingerprint(template["spec"]),
                "helm.sh/hook" in (metadata.get("annotations") or {}),
            ))
        except (KeyError, TypeError, AttributeError, ValueError, ArithmeticError, RecursionError):
            raise ManifestError("manifests_unreadable") from None
    return found


def _read(path: str) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)  # a FIFO must not block us, nor lose data to us
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ManifestError("manifests_not_rereadable")
        if info.st_size > MAX_FILE_BYTES:
            raise ManifestError("manifests_too_large")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read(MAX_FILE_BYTES).decode("utf-8", errors="replace")
    finally:
        os.close(fd)


def _files(path: str, recursive: bool) -> Iterable[str]:
    if not os.path.isdir(path):
        yield path
        return
    for root, directories, names in os.walk(path):
        directories.sort()
        for name in sorted(names):
            if name.endswith(_SUFFIXES):
                yield os.path.join(root, name)
        if not recursive:
            return


_KUSTOMIZE_PATHS = ("resources", "bases", "components", "crds", "configurations", "generators", "transformers")


def kustomization_is_local(path: str, depth: int = 0) -> bool:
    """False if building it could fetch anything, or if that cannot be ruled out.

    Raises ``ManifestError`` for YAML too complex to inspect.
    """
    if depth > 8 or "://" in path or not os.path.isdir(path):
        return False
    for name in ("kustomization.yaml", "kustomization.yml", "Kustomization"):
        file = os.path.join(path, name)
        if os.path.isfile(file):
            break
    else:
        return False
    try:
        body = yamlsafe.load(_read(file)) or {}
        entries = [e for key in _KUSTOMIZE_PATHS for e in body.get(key) or [] if "\n" not in str(e)]
        entries += [p["path"] for p in body.get("patches") or [] if isinstance(p, dict) and p.get("path")]
        if body.get("helmCharts") or body.get("openapi"):
            return False
        for entry in entries:
            target = os.path.join(path, str(entry))
            if os.path.isdir(target):
                if not kustomization_is_local(target, depth + 1):
                    return False
            elif not os.path.isfile(target):
                return False
    except yamlsafe.UnsafeYaml:
        raise ManifestError("manifests_too_complex") from None
    except ManifestError as exc:
        if exc.code == "manifests_too_complex":
            raise
        return False
    except (OSError, ValueError, TypeError, AttributeError, yaml.YAMLError, RecursionError):
        return False
    return True


def load_files(paths: Iterable[str], recursive: bool, stdin_text: str | None) -> tuple[list[str], list[str]]:
    """Return the texts that could be read and codes for what could not."""
    texts: list[str] = []
    problems: list[str] = []
    total = count = 0
    for path in paths:
        if path in ("-", "/dev/stdin"):
            if stdin_text is None:
                problems.append("stdin_not_inspectable")
            else:
                texts.append(stdin_text)
            continue
        if "://" in path:
            problems.append("url_manifest")  # fetching it would be a second, different request
            continue
        if path.startswith(("/dev/", "/proc/")):
            problems.append("manifests_not_rereadable")
            continue
        try:
            for file in _files(path, recursive):
                count += 1
                if count > MAX_FILES:
                    raise ManifestError("manifests_too_large")
                text = _read(file)
                total += len(text)
                if total > MAX_TOTAL_BYTES:
                    raise ManifestError("manifests_too_large")
                texts.append(text)
        except ManifestError as exc:
            problems.append(exc.code)
        except (OSError, ValueError):
            problems.append("manifests_unreadable")
    return texts, problems
