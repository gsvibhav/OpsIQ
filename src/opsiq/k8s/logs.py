"""Bounded, redacting collection of container logs.

One stream per container instance. Lines are written as they arrive; nothing is
filtered by content. Every way a stream can end early is recorded as a gap, and
completeness is never claimed: the kubelet can rotate or discard lines unseen.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..evidence import ContainerRef, EvidenceStatus, Gap, LogLine, RunStore
from ..security import SafeText, StreamSanitizer
from .client import Api
from .errors import ApiError, Category, backoff

MAX_STREAMS = 50
MAX_TRACKED = 1000  # container instances
MAX_RECONNECTS = 30
MAX_CONSECUTIVE = 8
RECENT_LINES = 2000  # remembered per stream to recognise replayed lines
SILENT_SECONDS = 20.0  # a stream that has sent nothing for this long is reopened once
PROBE_SECONDS = 1.0  # one question per silent stream when observation ends
PREVIOUS_LINES = 2000
PREVIOUS_BYTES = 1024 * 1024
_STAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z")

Key = tuple[str, str, int]  # pod uid, container, restart count


def _order(stamp: re.Match[str]) -> str:
    return f"{stamp[1]}.{(stamp[2] or '').ljust(9, '0')}"


class Replay:
    """Recognises lines already processed, before redaction, so its state stays continuous."""

    def __init__(self) -> None:
        self._recent: deque[tuple[str, int]] = deque(maxlen=RECENT_LINES)
        self._members: set[tuple[str, int]] = set()
        self._newest = ""
        self._boundary = ""  # newest line of the earlier connection while resuming
        self._overlapped = False
        self.duplicates = 0
        self.unverified = False  # resumed without meeting any line seen before

    def reconnect(self) -> None:
        self._boundary, self._overlapped, self.unverified = self._newest, False, False

    def accept(self, raw: str) -> bool:
        stamp = _STAMP.match(raw)
        if not stamp:
            return True
        at = _order(stamp)
        item = (at, hash(raw))
        if self._boundary:
            if item in self._members or (self._recent and at < min(self._recent[0][0], self._boundary)):
                self.duplicates += 1
                self._overlapped = True
                return False
            if at > self._boundary:
                self.unverified = not self._overlapped
                self._boundary = ""
        if len(self._recent) == self._recent.maxlen:
            self._members.discard(self._recent[0])
        self._recent.append(item)
        self._members.add(item)
        self._newest = max(self._newest, at)
        return True


@dataclass
class Stream:
    ref: ContainerRef  # restart_count identifies the instance
    preexisting: bool
    order: int
    running: bool = True
    failing: bool = False
    replay: Replay = field(default_factory=Replay)
    sanitizer: StreamSanitizer = field(init=False)
    task: asyncio.Task[None] | None = None
    finished: bool = False  # nothing more to do
    complete: bool = False  # read to a clean end of a terminated container
    deleted: bool = False
    deletion_recorded: bool = False
    last_line: float | None = None
    connections: int = 0
    received: bool = False
    reopened: bool = False  # already tried again after silence
    lines: int = 0
    oversized_reported: int = 0
    failure_reported: bool = False

    def __post_init__(self) -> None:
        self.sanitizer = StreamSanitizer(accept=self.replay.accept)

    @property
    def key(self) -> Key:
        return (self.ref.pod.uid or self.ref.pod.name, self.ref.container, self.ref.restart_count)


class LogCollector:
    def __init__(self, api: Api, store: RunStore, now: Callable[[], str], max_streams: int = MAX_STREAMS) -> None:
        self.api, self.store, self.now = api, store, now
        self.max_streams = max_streams
        self.started = time.monotonic()
        self.streams: dict[Key, Stream] = {}
        self._previous: set[asyncio.Task[None]] = set()
        self._previous_slots = asyncio.Semaphore(4)
        self._previous_done: set[Key] = set()
        self._restarts: dict[tuple[str, str], int] = {}
        self._intake = True
        self._closed = False
        self.still_running = 0
        self.unknown = 0  # silent streams whose node could not be asked
        self._cancelled: set[asyncio.Task[None]] = set()  # preempted, not yet finished

    # ------------------------------------------------------------------ input
    def container(self, ref: ContainerRef, *, has_log: bool, running: bool, failing: bool, preexisting: bool) -> None:
        """Called for every observed container status. ``ref.restart_count`` is the current one."""
        if self._closed:
            return
        uid = ref.pod.uid or ref.pod.name
        seen = self._restarts.get((uid, ref.container))
        self._restarts[(uid, ref.container)] = ref.restart_count
        first_new = seen is None and not preexisting and ref.restart_count > 0
        if (seen is not None and ref.restart_count > seen) or first_new:
            self._restarted(ref, ref.restart_count - (seen if seen is not None else 0), preexisting)

        for key, other in self.streams.items():
            if key[:2] == (uid, ref.container) and key[2] != ref.restart_count:
                other.running = False
        if not has_log:
            return
        key = (uid, ref.container, ref.restart_count)
        stream = self.streams.get(key)
        if stream is None:
            if len(self.streams) >= MAX_TRACKED:
                self._gap(ref, "TrackingLimit", EvidenceStatus.UNAVAILABLE)
                return
            stream = self.streams[key] = Stream(ref, preexisting, len(self.streams))
        stream.running, stream.failing = running, failing
        self._schedule()

    def pod_deleted(self, uid: str) -> None:
        for key, stream in self.streams.items():
            if key[0] != uid or stream.deleted:
                continue
            stream.deleted = True
            if stream.task is None and not stream.finished:
                self._gap(stream.ref, "DeletedBeforeCapture", EvidenceStatus.UNAVAILABLE)
                stream.finished = True
            elif not stream.complete and stream.running:
                stream.deletion_recorded = True
                self._gap(stream.ref, "PodDeleted", EvidenceStatus.INTERRUPTED)

    def stop_intake(self, reason: str) -> None:
        if self._intake:
            self._intake = False
            self.store.add_gap(Gap("logs", EvidenceStatus.TRUNCATED, reason, started=self.now()))
            for stream in self.streams.values():
                if stream.task:
                    stream.task.cancel()

    @property
    def busy(self) -> bool:
        """Work that will end by itself: previous-log reads and streams of dead containers."""
        return bool(self._previous) or any(
            s.task and not s.task.done() and not s.running for s in self.streams.values()
        )

    # ------------------------------------------------------------------ scheduling
    def _active(self) -> list[Stream]:
        return [s for s in self.streams.values() if s.task and not s.task.done()]

    def _schedule(self) -> None:
        if not self._intake or self._closed:
            return
        waiting = sorted(
            (s for s in self.streams.values() if not s.finished and (s.task is None or s.task.done())),
            key=lambda s: (not s.failing, s.order),
        )
        active = self._active()
        for stream in waiting:
            if len(active) >= self.max_streams:
                # a failing container is worth more than a healthy, quiet one
                victim = next((a for a in sorted(active, key=lambda a: -a.order) if a.running and not a.failing), None)
                if not (stream.failing and victim and victim.task):
                    break
                victim.task.cancel()
                self._cancelled.add(victim.task)
                victim.task.add_done_callback(self._cancelled.discard)
                victim.task = None
                active.remove(victim)
                self._gap(victim.ref, "Preempted", EvidenceStatus.INTERRUPTED, started=self.now())
            stream.task = asyncio.create_task(self._follow(stream))
            stream.task.add_done_callback(self._ended)
            active.append(stream)

    def _ended(self, task: asyncio.Task[None]) -> None:
        if not task.cancelled():
            if task.exception() is not None:  # retrieve it: the message must not be printed
                for stream in self.streams.values():
                    if stream.task is task:
                        stream.finished = True
                        self._gap(stream.ref, "CollectorError", EvidenceStatus.INTERRUPTED)
            self._schedule()

    # ------------------------------------------------------------------ reading
    def _params(self, stream: Stream) -> dict[str, Any]:
        params: dict[str, Any] = {"container": stream.ref.container, "timestamps": True}
        if stream.last_line is not None:
            params["since_seconds"] = int(time.monotonic() - stream.last_line) + 5
        elif stream.preexisting:  # lines written before the command ran are not ours
            params["since_seconds"] = int(time.monotonic() - self.started) + 2
        return params

    def _receive(self, stream: Stream, chunk: bytes) -> None:
        stream.received = True
        stream.last_line = time.monotonic()
        self._write(stream, stream.sanitizer.feed(chunk))

    def _write(self, stream: Stream, safe: list[SafeText], previous: bool = False) -> None:
        for text in safe:
            stamp = _STAMP.match(str(text))
            try:
                self.store.add(LogLine(stream.ref, text, at=stamp[0] if stamp else None, previous=previous))
            except (TypeError, ValueError):
                self._gap(stream.ref, "InvalidRecord", EvidenceStatus.TRUNCATED)
            stream.lines += 1
        if stream.replay.unverified:
            stream.replay.unverified = False
            self._gap(stream.ref, "NoOverlapAfterReconnect", EvidenceStatus.TRUNCATED, started=self.now())

    def _account(self, stream: Stream) -> None:
        fresh = stream.sanitizer.oversized - stream.oversized_reported
        if fresh:
            stream.oversized_reported += fresh
            self._gap(stream.ref, "OversizedLines", EvidenceStatus.TRUNCATED, count=fresh)
        if stream.sanitizer.failed and not stream.failure_reported:
            stream.failure_reported = True
            self._gap(stream.ref, "RedactionFailed", EvidenceStatus.TRUNCATED)

    async def _follow(self, stream: Stream) -> None:
        ref = stream.ref
        failures = 0
        gap: tuple[str, str] | None = None
        while True:
            try:
                if stream.connections:
                    stream.replay.reconnect()
                stream.connections += 1
                response = await self.api.open(
                    self.api.logs.read_namespaced_pod_log,
                    ref.pod.name,
                    ref.pod.namespace,
                    follow=True,
                    read_timeout=None,
                    **self._params(stream),
                )
                if gap:
                    self._gap(ref, gap[0], EvidenceStatus.INTERRUPTED, started=gap[1], ended=self.now(), count=0)
                    gap, failures = None, 0
                try:
                    chunks = response.content.iter_any().__aiter__()
                    if not (stream.received or stream.reopened):
                        first = asyncio.ensure_future(chunks.__anext__())
                        try:
                            done, _ = await asyncio.wait({first}, timeout=SILENT_SECONDS)
                        finally:
                            if not first.done():
                                first.cancel()
                        if not done:  # quiet, or the node's follower stalled: ask once more
                            stream.reopened = True
                            continue
                        with contextlib.suppress(StopAsyncIteration):
                            self._receive(stream, first.result())
                    async for chunk in chunks:
                        self._receive(stream, chunk)
                        await asyncio.sleep(0)  # keep heartbeats and other streams alive in a flood
                finally:
                    response.close()
                for _ in range(20):  # the status update can arrive after the end of the log
                    if not stream.running or stream.deleted:
                        break
                    await asyncio.sleep(0.1)
                if not stream.running:
                    self._write(stream, stream.sanitizer.finish())
                    self._account(stream)
                    stream.finished = stream.complete = True
                    return
                raise ApiError(Category.CONNECTION)  # ended although the container still runs
            except asyncio.CancelledError:
                stream.sanitizer.finish(interrupted=True)
                self._account(stream)
                raise
            except ApiError as exc:
                error = exc
            except Exception:  # noqa: BLE001 - the stream broke; the message may hold data
                error = ApiError(Category.CONNECTION)

            stream.sanitizer.finish(interrupted=True)  # never keep half a line
            self._account(stream)
            if stream.deleted or error.category in (Category.FORBIDDEN, Category.NOT_FOUND):
                if not stream.deletion_recorded:
                    reason = "PodDeleted" if stream.deleted else error.category.value
                    self._gap(ref, reason, EvidenceStatus.UNAVAILABLE)
                stream.finished = True
                return
            failures += 1
            if gap is None:
                gap = (error.category.value, self.now())
                self._gap(ref, gap[0], EvidenceStatus.INTERRUPTED, started=gap[1])
            if failures >= MAX_CONSECUTIVE or stream.connections > MAX_RECONNECTS:
                self._gap(ref, "RetriesExhausted", EvidenceStatus.UNAVAILABLE)
                stream.finished = True
                return
            await asyncio.sleep(backoff(failures, error.retry_after))

    def _restarted(self, ref: ContainerRef, by: int, preexisting: bool) -> None:
        uid = ref.pod.uid or ref.pod.name
        instance = ref.restart_count - 1
        key = (uid, ref.container, instance)
        if by > 1:
            self._gap(ref, "InstanceMissed", EvidenceStatus.UNAVAILABLE, count=by - 1)
        stream = self.streams.get(key)
        if key in self._previous_done or (stream and stream.complete) or not self._intake:
            return
        self._previous_done.add(key)
        if stream is None:
            old = ContainerRef(ref.pod, ref.container, instance, ref.init, ref.image, ref.owners, ref.preexisting)
            stream = Stream(old, preexisting, len(self.streams), running=False)
            stream.finished = True
            self.streams[key] = stream
        task = asyncio.create_task(self._fetch_previous(stream))
        self._previous.add(task)
        task.add_done_callback(self._previous.discard)

    async def _fetch_previous(self, stream: Stream) -> None:
        ref = stream.ref
        async with self._previous_slots:
            if stream.task and not stream.task.done():  # let the live stream reach its end first
                await asyncio.wait({stream.task}, timeout=3)
                if stream.complete:
                    return
                stream.task.cancel()
                await asyncio.gather(stream.task, return_exceptions=True)
            stream.finished = True
            for attempt in range(3):
                try:
                    stream.replay.reconnect()
                    response = await self.api.open(
                        self.api.logs.read_namespaced_pod_log,
                        ref.pod.name,
                        ref.pod.namespace,
                        container=ref.container,
                        previous=True,
                        timestamps=True,
                        tail_lines=PREVIOUS_LINES,
                        limit_bytes=PREVIOUS_BYTES,
                        total_timeout=20,
                    )
                    try:
                        async for chunk in response.content.iter_any():
                            self._write(stream, stream.sanitizer.feed(chunk), previous=True)
                            await asyncio.sleep(0)
                    finally:
                        response.close()
                    self._write(stream, stream.sanitizer.finish(), previous=True)
                    self._account(stream)
                    return
                except asyncio.CancelledError:
                    stream.sanitizer.finish(interrupted=True)
                    raise
                except Exception as exc:  # noqa: BLE001
                    stream.sanitizer.finish(interrupted=True)
                    category = exc.category if isinstance(exc, ApiError) else Category.CONNECTION
                    if category in (Category.FORBIDDEN, Category.NOT_FOUND, Category.REJECTED) or attempt == 2:
                        self._gap(ref, "PreviousUnavailable", EvidenceStatus.UNAVAILABLE)
                        return
                    await asyncio.sleep(backoff(attempt))

    # ------------------------------------------------------------------ end
    async def close(self) -> None:
        self._closed = True
        silent: list[Stream] = []
        tasks = [s.task for s in self.streams.values() if s.task] + list(self._previous) + list(self._cancelled)
        for stream in self.streams.values():
            if stream.finished:
                continue
            if stream.task is None:
                self._gap(stream.ref, "StreamLimit", EvidenceStatus.UNAVAILABLE)
            elif not stream.task.done():
                if not stream.received:
                    silent.append(stream)
                self.still_running += 1
                self._gap(stream.ref, "ObservationEnded", EvidenceStatus.INTERRUPTED, started=self.now())
        for task in tasks:
            task.cancel()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), 1)
        await self._explain_silence(silent)

    async def _explain_silence(self, silent: list[Stream]) -> None:
        """A stream that sent nothing is not by itself a failure: ask the node what it has.

        Nothing there: the application was quiet, and no gap is recorded. Lines there:
        the stream failed to deliver them. No answer: whether there were logs is unknown.
        """
        probes = {asyncio.create_task(self._probe(stream)): stream for stream in silent}
        if not probes:
            return
        done, pending = await asyncio.wait(probes, timeout=PROBE_SECONDS)
        for probe in pending:
            probe.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        for probe, stream in probes.items():
            if probe not in done or probe.exception() is not None:
                self.unknown += 1
                self._gap(stream.ref, "LogAvailabilityUnknown", EvidenceStatus.UNKNOWN)

    async def _probe(self, stream: Stream) -> None:
        response = await self.api.open(
            self.api.logs.read_namespaced_pod_log,
            stream.ref.pod.name,
            stream.ref.pod.namespace,
            tail_lines=PREVIOUS_LINES,
            limit_bytes=PREVIOUS_BYTES,
            total_timeout=PROBE_SECONDS,
            **self._params(stream),
        )
        try:
            body = bytearray()
            async for chunk in response.content.iter_any():
                body += chunk
        finally:
            response.close()
        if not body:
            return
        self._gap(stream.ref, "StreamDeliveredNothing", EvidenceStatus.INTERRUPTED, started=self.now())
        self._write(stream, stream.sanitizer.feed(bytes(body)) + stream.sanitizer.finish())
        self._account(stream)

    def _gap(self, ref: ContainerRef, reason: str, status: EvidenceStatus, **kwargs: Any) -> None:
        self.store.add_gap(Gap("logs", status, reason, resource=ref.pod, container=ref.container, **kwargs))
