"""Work out which cluster and namespace the command will act on, without running anything.

Only the kubeconfig's server address and namespace are read here, so no
credential plug-in is started just to compare targets.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import yaml

from ..adapters.detect import Command
from ..security import yamlsafe


class TargetError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class View:
    context: str
    server: str
    namespace: str | None
    via: tuple[str, str] = ("", "")  # proxy and TLS server name, which also decide where requests land


@dataclass(frozen=True)
class Target:
    kubeconfig: str | None  # None: the default, as kubectl finds it
    context: str
    namespace: str
    notes: tuple[str, ...] = ()


def endpoint(server: str) -> str:
    """One spelling per API endpoint, so that equal means equal."""
    try:
        parts = urlsplit(server if "://" in server else f"https://{server}")
        port = parts.port or (80 if parts.scheme == "http" else 443)
        return f"{parts.scheme}://{(parts.hostname or '').lower()}:{port}{parts.path.rstrip('/')}"
    except ValueError:
        raise TargetError("target_unresolved") from None


def read_view(kubeconfig: str | None, context: str | None, cluster: str | None = None) -> View:
    """Merge files as client-go does: the first definition of a name wins."""
    if kubeconfig:
        paths = [kubeconfig]
    else:
        listed = [p for p in os.environ.get("KUBECONFIG", "").split(os.pathsep) if p]
        paths = listed or [os.path.expanduser("~/.kube/config")]
    current = None
    contexts: dict[str, dict[str, Any]] = {}
    clusters: dict[str, dict[str, Any]] = {}
    try:
        for path in paths:
            if not os.path.isfile(path):
                continue
            with open(path, "rb") as handle:
                document = yamlsafe.load(handle.read(4 * 1024 * 1024)) or {}
            current = current or document.get("current-context")
            for item in document.get("contexts") or []:
                contexts.setdefault(item["name"], item.get("context") or {})
            for item in document.get("clusters") or []:
                clusters.setdefault(item["name"], item.get("cluster") or {})
        name = context or current
        chosen = contexts[str(name)]
        definition = clusters[cluster or chosen["cluster"]]
        server = endpoint(str(definition["server"]))
        via = (str(definition.get("proxy-url") or ""), str(definition.get("tls-server-name") or ""))
    except (OSError, KeyError, TypeError, AttributeError, ValueError, yaml.YAMLError):
        raise TargetError("target_unresolved") from None
    return View(str(name), server, chosen.get("namespace"), via)


def resolve(command: Command, kubeconfig: str | None, context: str | None) -> Target:
    """``kubeconfig`` and ``context`` are the user's overrides for the observer's own access.

    The observer's endpoint is always compared with the command's. An override
    changes who reads, never whether a mismatch is accepted.
    """
    if command.unverifiable_target:
        raise TargetError("target_override")
    overridden = bool(kubeconfig or context)
    intended = read_view(command.kubeconfig, command.context, command.cluster)
    used_config = kubeconfig or command.kubeconfig
    chosen = read_view(used_config, context or (None if kubeconfig else command.context))
    wanted = endpoint(command.server) if command.server else intended.server
    if chosen.server != wanted or chosen.via != intended.via:
        moved = command.server or command.cluster
        raise TargetError("target_override" if moved and not overridden else "target_conflict")
    notes = ("identity_from_kubeconfig",) if command.identity_override and not overridden else ()
    namespace = command.namespace or intended.namespace or "default"
    return Target(used_config, chosen.context, namespace, notes)
