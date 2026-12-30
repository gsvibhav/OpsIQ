"""Bounded, private, append-only run directory.

Layout: manifest.json, records.jsonl, gaps.jsonl, logs/cNNNN.{head,tail0,tail1}.jsonl

Per container, the first lines (start-up errors) are always kept and the newest
lines are kept in two rotating segments, so the middle is what gets discarded.
Write errors never propagate: the store marks itself degraded and records a gap.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
import time
from dataclasses import dataclass, field, replace
from pathlib import Path

from .models import (
    SCHEMA_VERSION,
    Attribution,
    DeploymentIntent,
    EvidenceStatus,
    Gap,
    KubeEvent,
    LogLine,
    ResourceChange,
    StateTransition,
    WorkloadHealth,
    WorkloadStatus,
    to_dict,
)

Record = (LogLine | StateTransition | KubeEvent | WorkloadStatus | ResourceChange | DeploymentIntent | Attribution
          | WorkloadHealth)
_RECORDS = (LogLine, StateTransition, KubeEvent, WorkloadStatus, ResourceChange, DeploymentIntent, Attribution,
            WorkloadHealth)


class StoreUnavailable(RuntimeError):
    """The run directory could not be created safely."""


@dataclass(frozen=True)
class Limits:
    total_bytes: int = 50 * 1024 * 1024
    record_bytes: int = 32 * 1024
    log_bytes_per_container: int = 512 * 1024
    log_lines_per_container: int = 2000
    containers: int = 200
    gaps: int = 500
    reserved_fraction: float = 0.2  # of total_bytes, kept for facts so logs cannot crowd them out
    gap_fraction: float = 0.1  # of total_bytes, for gaps.jsonl only
    gap_detail_chars: int = 1024


@dataclass
class _Segment:
    size: int = 0
    lines: int = 0


@dataclass
class _ContainerLog:
    index: int
    head: _Segment = field(default_factory=_Segment)
    tail: list[_Segment] = field(default_factory=lambda: [_Segment(), _Segment()])
    active: int = 0
    head_full: bool = False


class RunStore:
    def __init__(self, path: Path, limits: Limits, facts_only: bool, include_logs: bool = True) -> None:
        self.path = path
        self.limits = limits
        self.facts_only = facts_only
        self.include_logs = include_logs and not facts_only
        self.degraded = False
        self.closed = False
        self._bytes = 0  # logs and records
        self._gap_bytes = 0
        self._logs: dict[tuple[str, str, str, int, bool], _ContainerLog] = {}
        self._gaps: dict[tuple[object, ...], Gap] = {}
        self._gap_overflow = 0
        self._records = 0

    @classmethod
    def create(
        cls, base: Path, *, facts_only: bool = False, include_logs: bool = True, limits: Limits | None = None
    ) -> RunStore:
        try:
            base = Path(base)
            if base.is_symlink():
                raise StoreUnavailable("output directory is a symbolic link")
            if not base.exists():
                base.mkdir(mode=0o700, parents=True)
                os.chmod(base, 0o700)
                _write_new(base / ".gitignore", b"*\n")
            run = base / f"run-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(4)}"
            run.mkdir(mode=0o700)
            os.chmod(run, 0o700)  # not subject to umask
            (run / "logs").mkdir(mode=0o700)
            os.chmod(run / "logs", 0o700)
        except OSError as exc:
            raise StoreUnavailable(f"cannot create run directory ({type(exc).__name__})") from None
        return cls(run, limits or Limits(), facts_only, include_logs)

    @property
    def gaps(self) -> list[Gap]:
        return list(self._gaps.values())

    def add(self, record: Record) -> bool:
        """Persist one record. Returns False if it was not stored."""
        if type(record) not in _RECORDS:
            raise TypeError("only evidence models can be stored")
        if self.closed:
            return False
        if isinstance(record, LogLine):
            return self._add_log(record)
        if self.facts_only and isinstance(record, KubeEvent):
            record = replace(record, message=None)
        data = self._encode(type(record).__name__, record)
        if data is None or not self._fits(len(data), reserved=0):
            self.add_gap(Gap("store", EvidenceStatus.TRUNCATED, "SizeLimit"))
            return False
        if not self._append(self.path / "records.jsonl", data):
            return False
        self._bytes += len(data)
        self._records += 1
        return True

    def add_gap(self, gap: Gap) -> None:
        if type(gap) is not Gap:
            raise TypeError("only Gap can be recorded")
        if self.facts_only or (gap.detail is not None and len(gap.detail) > self.limits.gap_detail_chars):
            gap = replace(gap, detail=None)
        key = (gap.source, gap.status, gap.reason, gap.resource, gap.container, gap.started)
        known = self._gaps.get(key)
        if known:
            self._gaps[key] = replace(known, count=known.count + gap.count, ended=gap.ended or known.ended)
            return
        if len(self._gaps) >= self.limits.gaps:
            self._gap_overflow += gap.count
            return
        self._gaps[key] = gap
        data = self._encode("Gap", gap)
        budget = int(self.limits.total_bytes * self.limits.gap_fraction)
        if data is not None and self._gap_bytes + len(data) <= budget:
            if self._append(self.path / "gaps.jsonl", data):  # early copy, survives a crash
                self._gap_bytes += len(data)

    def write_report(self, name: str, text: str) -> bool:
        """A file derived from the evidence, written once, after ``close``."""
        try:
            _write_new(self.path / name, text.encode("utf-8", "replace"))
            return True
        except OSError:
            self.degraded = True
            return False

    def close(self) -> bool:
        """Write the manifest. Returns False if it could not be written."""
        if self.closed:
            return True
        self.closed = True
        try:
            files = {
                str(p.relative_to(self.path)): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in sorted(self.path.rglob("*.jsonl"))
            }
            manifest = {
                "schema_version": SCHEMA_VERSION,
                "facts_only": self.facts_only,
                "logs_collected": self.include_logs,
                "log_completeness": "not_guaranteed" if self.include_logs else "not_collected",
                "degraded": self.degraded,
                "records": self._records,
                "gap_overflow": self._gap_overflow,
                "gaps": [to_dict(g) for g in self._gaps.values()],
                "files": files,
            }
            temp = self.path / "manifest.json.tmp"
            _write_new(temp, json.dumps(manifest, indent=1).encode())
            os.replace(temp, self.path / "manifest.json")
            return True
        except OSError:
            self.degraded = True
            return False

    # ------------------------------------------------------------------ internals
    def _add_log(self, record: LogLine) -> bool:
        if not self.include_logs:
            return False
        ref = record.container
        key = (ref.pod.namespace, ref.pod.uid or ref.pod.name, ref.container, ref.restart_count, record.previous)
        log = self._logs.get(key)
        if log is None:
            if len(self._logs) >= self.limits.containers:
                self._truncated(record, "ContainerLimit")
                return False
            log = self._logs[key] = _ContainerLog(index=len(self._logs) + 1)
        data = self._encode("LogLine", record)
        if data is None:
            self._truncated(record, "RecordTooLarge")
            return False
        head_bytes = self.limits.log_bytes_per_container // 4
        head_lines = self.limits.log_lines_per_container // 4
        stem = self.path / "logs" / f"c{log.index:04d}"
        if not log.head_full and log.head.size + len(data) <= head_bytes and log.head.lines < head_lines:
            segment, target = log.head, stem.with_suffix(".head.jsonl")
        else:
            log.head_full = True
            tail_bytes = (self.limits.log_bytes_per_container - head_bytes) // 2
            tail_lines = (self.limits.log_lines_per_container - head_lines) // 2
            if len(data) > tail_bytes:
                self._truncated(record, "RecordTooLarge")
                return False
            segment = log.tail[log.active]
            if segment.size + len(data) > tail_bytes or segment.lines >= tail_lines:
                log.active = 1 - log.active
                segment = log.tail[log.active]
                if segment.lines:
                    self._truncated(record, "OldLinesDiscarded", segment.lines)
                    if not self._remove(stem.with_suffix(f".tail{log.active}.jsonl"), segment):
                        return False
            target = stem.with_suffix(f".tail{log.active}.jsonl")
        if not self._fits(len(data), reserved=int(self.limits.total_bytes * self.limits.reserved_fraction)):
            self._truncated(record, "TotalSizeLimit")
            return False
        if not self._append(target, data):
            return False
        self._bytes += len(data)
        segment.size += len(data)
        segment.lines += 1
        return True

    def _truncated(self, record: LogLine, reason: str, count: int = 1) -> None:
        ref = record.container
        gap = Gap("logs", EvidenceStatus.TRUNCATED, reason, resource=ref.pod, container=ref.container, count=count)
        self.add_gap(gap)

    def _encode(self, kind: str, record: object) -> bytes | None:
        payload = {"v": SCHEMA_VERSION, "type": kind, **to_dict(record)}
        data = (json.dumps(payload, separators=(",", ":"), ensure_ascii=True) + "\n").encode()
        return data if len(data) <= self.limits.record_bytes else None

    def _fits(self, size: int, *, reserved: int) -> bool:
        usable = self.limits.total_bytes - int(self.limits.total_bytes * self.limits.gap_fraction)
        return self._bytes + size <= usable - reserved

    def _append(self, path: Path, data: bytes) -> bool:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise OSError("not a regular file")
                os.fchmod(fd, 0o600)
                before = os.fstat(fd).st_size
                try:
                    view = memoryview(data)
                    while view:
                        view = view[os.write(fd, view) :]
                except OSError:
                    os.ftruncate(fd, before)  # no half-written records
                    raise
            finally:
                os.close(fd)
        except OSError as exc:
            self._failed(exc)
            return False
        return True

    def _remove(self, path: Path, segment: _Segment) -> bool:
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            self._failed(exc)
            return False
        self._bytes -= segment.size
        segment.size = segment.lines = 0
        return True

    def _failed(self, exc: OSError) -> None:
        self.degraded = True
        key = ("store", EvidenceStatus.UNAVAILABLE, "WriteFailed", None, None, None)
        known = self._gaps.get(key)
        self._gaps[key] = (
            replace(known, count=known.count + 1) if known
            else Gap("store", EvidenceStatus.UNAVAILABLE, "WriteFailed")
        )


def _write_new(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
    finally:
        os.close(fd)
