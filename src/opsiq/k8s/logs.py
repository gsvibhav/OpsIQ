"""Bounded, redacting collection of container logs.

One stream per container instance. Every read starts at the beginning of the log
file the node holds, or resumes from a line already seen; if neither can be
shown, the sanitiser withholds what follows. The API cannot show that the file
itself is whole: the kubelet serves only the newest one after rotating. That risk
is documented, and ``--no-logs`` avoids it.

For an instance that may predate the observation, only lines stamped since it
began are kept, and they are marked unverified: the stamps come from the node's
clock and the start from the API server's.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from typing import Any

from ..evidence import ContainerRef, EvidenceStatus, Gap, LogLine, RunStore
from ..security import SafeText, StreamSanitizer
from .client import Api
from .errors import FORBIDDEN_RETRIES, ApiError, Category, backoff

MAX_STREAMS = 50
MAX_TRACKED = 1000  # container instances
MAX_RECONNECTS = 30
MAX_CONSECUTIVE = 8
RECENT_LINES = 2000  # remembered per stream to recognise replayed lines
SILENT_SECONDS = 20.0  # a stream that has sent nothing for this long is reopened once
PROBE_SECONDS = 1.0  # one question per silent stream when observation ends
PROBE_BYTES = 1024 * 1024
BACKLOG_BYTES = 16 * 1024 * 1024  # older text read per stream to reach the run, and per previous log
BACKLOG_TOTAL_BYTES = 64 * 1024 * 1024  # and in one run, each
_STAMP = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z")

Key = tuple[str, str, int]  # pod uid, container, restart count


def _order(stamp: re.Match[str]) -> str:
    return f"{stamp[1]}.{(stamp[2] or '').ljust(9, '0')}"


def _cutoff(date: str | None, elapsed: float) -> str:
    """When observation began, by the API server's clock, in the form log stamps are compared in.

    ``Date`` has whole seconds, so the latest time it can stand for is used: a
    line may be left out as too old, and counted, but an older one is not let in.
    """
    try:
        server = parsedate_to_datetime(date or "").astimezone(timezone.utc) + timedelta(seconds=1)
    except (TypeError, ValueError):
        server = datetime.now(timezone.utc)
    return (server - timedelta(seconds=elapsed)).strftime("%Y-%m-%dT%H:%M:%S.%f000")


class _BacklogTooLong(Exception):
    pass


class Replay:
    """Recognises lines already processed, before redaction, so its state stays continuous.

    After a reconnect, nothing new is taken as following on until the last line
    processed has been seen again. A line that is neither known nor preceded by
    it means text may be missing.
    """

    def __init__(self) -> None:
        self._recent: deque[tuple[str, int]] = deque(maxlen=RECENT_LINES)
        self._members: set[tuple[str, int]] = set()
        self._last: tuple[str, int] | None = None
        self._resuming = False
        self.duplicates = 0
        self.unverified = False  # resumed without meeting the last line, until a gap says so
        self.broke = False  # the same, until the sanitiser has been told

    def reconnect(self) -> None:
        self._resuming = self._last is not None

    @property
    def anchored(self) -> bool:
        """Whether there is an earlier line that a further read can be checked against."""
        return self._last is not None

    def accept(self, raw: str) -> bool:
        stamp = _STAMP.match(raw)
        item = (_order(stamp), hash(raw)) if stamp else None
        if self._resuming:
            # older than the oldest remembered is a replay only if something has been forgotten
            forgotten = len(self._recent) == self._recent.maxlen
            if item and (item in self._members or forgotten and item[0] < self._recent[0][0]):
                self.duplicates += 1
                self._resuming = item != self._last
                return False
            self._resuming = False
            self.broke = self.unverified = True
        if item is None:
            return True
        if len(self._recent) == self._recent.maxlen:
            self._members.discard(self._recent[0])
        self._recent.append(item)
        self._members.add(item)
        self._last = item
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
    verified: bool = False  # this instance began during the observation
    since: str | None = None  # otherwise, only lines stamped from here on are kept
    in_window: bool = False  # such a line has arrived
    backlog: int = 0  # bytes of older text read
    outside: int = 0  # lines left out as stamped before the observation
    uncertain: int = 0  # lines kept that cannot be shown to be from it
    unstamped: int = 0
    oversized_reported: int = 0
    quarantine_reported: int = 0
    loss_reported: bool = False
    failure_reported: bool = False

    def __post_init__(self) -> None:
        self.sanitizer = StreamSanitizer(accept=self._accept)

    def _accept(self, raw: str) -> bool:
        new = self.replay.accept(raw)
        if self.replay.broke:  # lines are missing before this one
            self.replay.broke = False
            self.sanitizer.lose_context()
        return new

    @property
    def key(self) -> Key:
        return (self.ref.pod.uid or self.ref.pod.name, self.ref.container, self.ref.restart_count)


class LogCollector:
    def __init__(self, api: Api, store: RunStore, now: Callable[[], str], max_streams: int = MAX_STREAMS) -> None:
        self.api, self.store, self.now = api, store, now
        self.max_streams = max_streams
        self.started = time.monotonic()
        self.streams: dict[Key, Stream] = {}
        self._allowed: set[str] = set()  # namespaces where a log read has succeeded
        self._previous: set[asyncio.Task[None]] = set()
        self._previous_slots = asyncio.Semaphore(4)
        self._previous_done: set[Key] = set()
        self._restarts: dict[tuple[str, str], int] = {}
        self._intake = True
        self._closed = False
        self._backlog = 0
        self._previous_bytes = 0
        self._first: dict[tuple[str, str], int] = {}  # restart count when first seen
        self._born: set[str] = set()  # pods that did not exist when observation began
        self.still_running = 0
        self.unknown = 0  # silent streams whose node could not be asked
        self._cancelled: set[asyncio.Task[None]] = set()  # preempted, not yet finished

    # ------------------------------------------------------------------ input
    def container(
        self, ref: ContainerRef, *, has_log: bool, running: bool, failing: bool, preexisting: bool, born: bool = False
    ) -> None:
        """Called for every observed container status. ``ref.restart_count`` is the current one.

        ``born``: the pod appeared after the observation began, so all it logs belongs to it.
        """
        if self._closed:
            return
        uid = ref.pod.uid or ref.pod.name
        if born:
            self._born.add(uid)
        self._first.setdefault((uid, ref.container), ref.restart_count)
        seen = self._restarts.get((uid, ref.container))
        self._restarts[(uid, ref.container)] = ref.restart_count
        first_new = seen is None and not preexisting and ref.restart_count > 0
        restarted = seen is not None and ref.restart_count > seen
        if restarted or first_new:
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
            stream = self.streams[key] = Stream(ref, preexisting, len(self.streams),
                                                verified=self._began_during(uid, ref.container, ref.restart_count))
        stream.running, stream.failing = running, failing
        self._schedule()

    def _began_during(self, uid: str, container: str, instance: int) -> bool:
        return uid in self._born or instance > self._first[(uid, container)]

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
        """The whole file at first, so nothing the redactor needs is skipped."""
        params: dict[str, Any] = {"container": stream.ref.container, "timestamps": True}
        if stream.last_line is not None:
            params["since_seconds"] = int(time.monotonic() - stream.last_line) + 5
        return params

    def _bound(self, stream: Stream, response: Any) -> None:
        if not stream.verified and stream.since is None:
            stream.since = _cutoff(response.headers.get("Date"), time.monotonic() - self.started)

    def _receive(self, stream: Stream, chunk: bytes) -> None:
        stream.received = True
        stream.last_line = time.monotonic()
        self._write(stream, stream.sanitizer.feed(chunk))
        if stream.since and not stream.in_window:
            stream.backlog += len(chunk)
            self._backlog += len(chunk)
            if stream.backlog > BACKLOG_BYTES or self._backlog > BACKLOG_TOTAL_BYTES:
                raise _BacklogTooLong

    def _write(self, stream: Stream, safe: list[SafeText], previous: bool = False) -> None:
        for text in safe:
            stamp = _STAMP.match(str(text))
            if not stream.verified:
                if stamp is None:  # it cannot be placed in time, so it is not kept
                    stream.unstamped += 1
                    continue
                if stream.since is None or _order(stamp) < stream.since:
                    stream.outside += 1
                    continue
                stream.in_window = True
                stream.uncertain += 1
            elif stamp is None:
                stream.unstamped += 1
            try:
                self.store.add(LogLine(stream.ref, text, at=stamp[0] if stamp else None, previous=previous,
                                       time_verified=stream.verified))
            except (TypeError, ValueError):
                self._gap(stream.ref, "InvalidRecord", EvidenceStatus.TRUNCATED)
            stream.lines += 1
        if stream.replay.unverified:
            stream.replay.unverified = False
            self._gap(stream.ref, "NoOverlapAfterReconnect", EvidenceStatus.TRUNCATED, started=self.now())

    def _account(self, stream: Stream) -> None:
        """Turn what was counted since the last call into gaps."""
        fresh = stream.sanitizer.oversized - stream.oversized_reported
        if fresh:
            stream.oversized_reported += fresh
            self._gap(stream.ref, "OversizedLines", EvidenceStatus.TRUNCATED, count=fresh)
        withheld = stream.sanitizer.quarantined - stream.quarantine_reported
        if withheld or (stream.sanitizer.lost and not stream.loss_reported):
            stream.quarantine_reported += withheld
            stream.loss_reported = True
            self._gap(stream.ref, "ContextLost", EvidenceStatus.TRUNCATED, count=withheld)
        for reason, status, count in (
            ("OutsideTimeWindow", EvidenceStatus.TRUNCATED, stream.outside),
            ("TimeBoundaryUnverified", EvidenceStatus.UNKNOWN, stream.uncertain),
            ("MissingTimestamp", EvidenceStatus.UNKNOWN, stream.unstamped),
        ):
            if count:
                self._gap(stream.ref, reason, status, count=count)
        stream.outside = stream.uncertain = stream.unstamped = 0
        if stream.sanitizer.failed and not stream.failure_reported:
            stream.failure_reported = True
            self._gap(stream.ref, "RedactionFailed", EvidenceStatus.TRUNCATED)

    async def _follow(self, stream: Stream) -> None:
        ref = stream.ref
        failures = denials = 0
        gap: tuple[str, str] | None = None
        while True:
            try:
                if stream.connections:
                    stream.replay.reconnect()
                    if stream.received and not stream.replay.anchored:
                        stream.sanitizer.lose_context()  # only part of a line had arrived
                stream.connections += 1
                params = self._params(stream)
                response = await self.api.open(
                    self.api.logs.read_namespaced_pod_log,
                    ref.pod.name,
                    ref.pod.namespace,
                    follow=True,
                    read_timeout=None,
                    **params,
                )
                self._bound(stream, response)
                self._allowed.add(ref.pod.namespace)
                denials = 0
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
            except _BacklogTooLong:
                stream.sanitizer.finish(interrupted=True)
                self._account(stream)
                self._gap(ref, "BacklogLimit", EvidenceStatus.UNAVAILABLE)
                stream.finished = True
                return
            except ApiError as exc:
                error = exc
            except Exception:  # noqa: BLE001 - the stream broke; the message may hold data
                error = ApiError(Category.CONNECTION)

            stream.sanitizer.finish(interrupted=True)  # never keep half a line
            self._account(stream)
            # a restarting API server or kubelet can refuse, or not yet know, what it served a moment ago
            worked = (error.category is Category.FORBIDDEN and ref.pod.namespace in self._allowed
                      or error.category is Category.NOT_FOUND and stream.received)
            if worked and not stream.deleted and denials < FORBIDDEN_RETRIES:
                denials += 1
                error = ApiError(Category.CONNECTION)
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
            stream = Stream(old, preexisting, len(self.streams), running=False,
                            verified=self._began_during(uid, ref.container, instance))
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
                    if self._previous_bytes >= BACKLOG_TOTAL_BYTES:
                        self._gap(ref, "PreviousUnavailable", EvidenceStatus.UNAVAILABLE)
                        return
                    stream.replay.reconnect()
                    response = await self.api.open(
                        self.api.logs.read_namespaced_pod_log,
                        ref.pod.name,
                        ref.pod.namespace,
                        container=ref.container,
                        previous=True,
                        timestamps=True,
                        limit_bytes=BACKLOG_BYTES,  # from the first line, not a tail
                        total_timeout=20,
                    )
                    self._bound(stream, response)
                    read = 0
                    try:
                        async for chunk in response.content.iter_any():
                            read += len(chunk)
                            self._previous_bytes += len(chunk)
                            self._write(stream, stream.sanitizer.feed(chunk), previous=True)
                            await asyncio.sleep(0)
                    finally:
                        response.close()
                    cut = read >= BACKLOG_BYTES
                    self._write(stream, stream.sanitizer.finish(interrupted=cut), previous=True)
                    self._account(stream)
                    if cut:  # the newest lines are the ones missing
                        self._gap(ref, "PreviousTruncated", EvidenceStatus.TRUNCATED)
                    return
                except asyncio.CancelledError:
                    stream.sanitizer.finish(interrupted=True)
                    self._account(stream)
                    raise
                except Exception as exc:  # noqa: BLE001
                    stream.sanitizer.finish(interrupted=True)
                    self._account(stream)
                    category = exc.category if isinstance(exc, ApiError) else Category.CONNECTION
                    if category is Category.FORBIDDEN and ref.pod.namespace in self._allowed:
                        category = Category.CONNECTION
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
            limit_bytes=PROBE_BYTES,  # from the first line: a tail would start in mid-log
            total_timeout=PROBE_SECONDS,
            **self._params(stream),
        )
        try:
            self._bound(stream, response)
            body = bytearray()
            async for chunk in response.content.iter_any():
                body += chunk
        finally:
            response.close()
        if not body:
            return
        before = (stream.lines, stream.sanitizer.quarantined)
        cut = len(body) >= PROBE_BYTES
        self._write(stream, stream.sanitizer.feed(bytes(body)))
        self._write(stream, stream.sanitizer.finish(interrupted=cut))
        self._account(stream)
        if cut or (stream.lines, stream.sanitizer.quarantined) != before:  # there was something for this run
            self._gap(stream.ref, "StreamDeliveredNothing", EvidenceStatus.INTERRUPTED, started=self.now())

    def _gap(self, ref: ContainerRef, reason: str, status: EvidenceStatus, **kwargs: Any) -> None:
        self.store.add_gap(Gap("logs", status, reason, resource=ref.pod, container=ref.container, **kwargs))
