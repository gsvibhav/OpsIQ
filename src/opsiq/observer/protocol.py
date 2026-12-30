"""Contract between the wrapper and the observer process (JSON lines over two pipes)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol

MAX_LINE = 64 * 1024  # status messages; the wrapper rejects anything longer


class Health(str, Enum):
    HEALTHY = "healthy"
    UNHEALTHY = "unhealthy"  # only when conclusive
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ObservationSpec:
    argv: tuple[str, ...]  # may contain secrets: never log it or put it on a command line
    facts_only: bool = False
    observe_timeout: float = 180.0
    namespaces: tuple[str, ...] = ()  # explicit scope until attribution exists (M4)
    selector: str = ""
    kubeconfig: str | None = None
    context: str | None = None
    output_dir: str | None = None
    stdin_manifest: str | None = None  # a copy read without moving the command's file offset
    preflight: bool = True
    preflight_remote: bool = False
    include_logs: bool = True
    show_excerpts: bool = False  # application text in the terminal summary


@dataclass(frozen=True)
class Summary:
    health: Health = Health.UNKNOWN
    notes: tuple[str, ...] = ()  # fixed codes, never free text
    gaps: int = 0
    attribution: tuple[int, int, int] = (0, 0, 0)  # matched, probable, ambiguous workloads
    report: tuple[str, ...] = ()  # short terminal report, already sanitised


class Observation(Protocol):
    """Implemented by the backend that runs inside the observer process.

    The observer's stdin is /dev/null, so nothing here can consume the command's
    input. Work such as the Helm preflight (M4) starts in ``start`` as a task,
    must not delay ``start``'s return, must have its own time limit, and is
    cancelled when the process ends.
    """

    async def start(self, spec: ObservationSpec) -> None:
        """Return once observation is in place; the command starts after this."""

    async def command_finished(self, exit_code: int) -> None: ...

    async def finish(self, budget: float) -> Summary:
        """Wrap up within ``budget`` seconds. Optional attribute ``run_id`` names the evidence."""


def encode(message: dict[str, Any]) -> bytes:
    return (json.dumps(message, separators=(",", ":")) + "\n").encode("ascii")


def decode(line: bytes) -> dict[str, Any]:
    message = json.loads(line)
    if not isinstance(message, dict) or not isinstance(message.get("type"), str):
        raise ValueError("malformed message")
    return message
