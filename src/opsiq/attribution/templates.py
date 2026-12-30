"""Fingerprints of pod templates, to compare what was rendered with what is live.

Only fields the API server does not fill in by itself are compared. The values,
which may be sensitive, stay in memory; only a hash of them is kept, and it is
never written out.
"""

from __future__ import annotations

import hashlib
import json
import re
from decimal import Decimal, InvalidOperation
from typing import Any

_IGNORED_LABELS = {"pod-template-hash", "controller-revision-hash", "pod-template-generation", "controller-uid",
                   "job-name"}
_IGNORED_PREFIXES = ("batch.kubernetes.io/", "kubectl.kubernetes.io/", "deployment.kubernetes.io/", "checksum/")
MAX_SERIALISED = 4 * 1024 * 1024  # characters of one template
_QUANTITY = re.compile(r"([+-]?[0-9.]+(?:[eE][+-]?\d+)?)(n|u|m|k|M|G|T|P|E|Ki|Mi|Gi|Ti|Pi|Ei)?")
_SCALE = {
    "n": Decimal("1e-9"), "u": Decimal("1e-6"), "m": Decimal("1e-3"), "k": Decimal(10**3), "M": Decimal(10**6),
    "G": Decimal(10**9), "T": Decimal(10**12), "P": Decimal(10**15), "E": Decimal(10**18), "Ki": Decimal(2**10),
    "Mi": Decimal(2**20), "Gi": Decimal(2**30), "Ti": Decimal(2**40), "Pi": Decimal(2**50), "Ei": Decimal(2**60),
}


def _quantity(value: object) -> str:
    text = str(value)
    match = _QUANTITY.fullmatch(text)
    if match:
        try:
            return str((Decimal(match[1]) * _SCALE.get(match[2] or "", Decimal(1))).normalize())
        except (ArithmeticError, InvalidOperation, ValueError):
            return text
    return text


def _env(item: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"name": item.get("name")}
    if item.get("value") not in (None, ""):
        out["value"] = item["value"]
    source = item.get("valueFrom")
    if source:
        source = {k: dict(v) for k, v in source.items()}
        source.get("fieldRef", {}).pop("apiVersion", None)
        if str(source.get("resourceFieldRef", {}).get("divisor")) == "0":
            del source["resourceFieldRef"]["divisor"]
        out["valueFrom"] = source
    return out


def _container(item: dict[str, Any], resources: bool) -> dict[str, Any]:
    out = {
        "name": item.get("name"),
        "image": item.get("image"),
        "command": item.get("command") or [],
        "args": item.get("args") or [],
        "env": [_env(e) for e in item.get("env") or []],
        "envFrom": item.get("envFrom") or [],
        "ports": [[p.get("containerPort"), p.get("protocol") or "TCP"] for p in item.get("ports") or []],
    }
    if resources:
        given = item.get("resources") or {}
        out["resources"] = {
            kind: {name: _quantity(v) for name, v in (given.get(kind) or {}).items()}
            for kind in ("limits", "requests")
        }
    return out


def _kept(mapping: dict[str, Any] | None) -> dict[str, str]:
    return {
        k: str(v) for k, v in (mapping or {}).items()
        if k not in _IGNORED_LABELS and not k.startswith(_IGNORED_PREFIXES)
    }


def _digest(value: object) -> str:
    digest, size = hashlib.sha256(), 0
    for chunk in json.JSONEncoder(sort_keys=True, default=str).iterencode(value):
        size += len(chunk)
        if size > MAX_SERIALISED:
            raise ValueError("template too large")
        digest.update(chunk.encode())
    return digest.hexdigest()


def containers_fingerprint(spec: dict[str, Any]) -> str:
    """What identifies the software in a running pod, whatever admission added around it."""
    return _digest([[_container(c, False) for c in spec.get(k) or []] for k in ("initContainers", "containers")])


def template_fingerprint(template: dict[str, Any]) -> str:
    spec = template.get("spec") or {}
    metadata = template.get("metadata") or {}
    return _digest({
        "containers": [[_container(c, True) for c in spec.get(k) or []] for k in ("initContainers", "containers")],
        "labels": _kept(metadata.get("labels")),
        "annotations": _kept(metadata.get("annotations")),
    })
