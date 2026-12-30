"""List-then-watch of one resource kind in one namespace.

Resumes from the last resourceVersion, relists when it has expired, and records
every interruption. Objects are handled as plain JSON: nothing is kept except
what the callbacks extract.
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any

from .client import Api
from .errors import FORBIDDEN_RETRIES, ApiError, Category, backoff

PAGE = 200
MAX_PAGE_BYTES = 32 * 1024 * 1024
MAX_EVENT_BYTES = 4 * 1024 * 1024
MAX_OBJECTS = 5000
MAX_FAILURES = 60  # consecutive; about ten minutes with the backoff ceiling
WATCH_SECONDS = 240

OnObject = Callable[[str, str, str, dict[str, Any]], None]  # kind, namespace, change, object
OnGap = Callable[..., None]


async def lines(response: Any, limit: int = MAX_EVENT_BYTES) -> AsyncIterator[bytes | None]:
    """Complete lines of a streamed response; None stands for one that was too long."""
    buffer = bytearray()
    skipping = False
    async for chunk in response.content.iter_any():
        start = 0
        while (end := chunk.find(b"\n", start)) >= 0:
            if skipping:
                skipping = False
            else:
                buffer += chunk[start:end]
                yield bytes(buffer) if len(buffer) <= limit else None
            buffer.clear()
            start = end + 1
        if not skipping:
            buffer += chunk[start:]
            if len(buffer) > limit:
                buffer.clear()
                skipping = True
                yield None


async def read_json(response: Any, limit: int = MAX_PAGE_BYTES) -> dict[str, Any]:
    data = bytearray()
    try:
        async for chunk in response.content.iter_any():
            data += chunk
            if len(data) > limit:
                raise ApiError(Category.REJECTED)
        value = json.loads(bytes(data))
    except (asyncio.CancelledError, ApiError):
        raise
    except Exception:  # noqa: BLE001
        raise ApiError(Category.CONNECTION) from None
    finally:
        response.close()
    if not isinstance(value, dict):
        raise ApiError(Category.REJECTED)
    return value


class Watcher:
    def __init__(
        self,
        api: Api,
        kind: str,
        namespace: str,
        call: Callable[..., Awaitable[Any]],
        selector: str | None,
        on_object: OnObject,
        on_gap: OnGap,
        now: Callable[[], str],
    ) -> None:
        self.api, self.kind, self.namespace, self.call = api, kind, namespace, call
        self.params: dict[str, Any] = {"label_selector": selector} if selector else {}
        self.on_object, self.on_gap, self.now = on_object, on_gap, now
        self.listed = asyncio.Event()  # set after the first list, or when it is impossible
        self.stopped: Category | None = None
        self._known: dict[str, dict[str, Any]] = {}  # uid -> identity of objects seen
        self._gap: tuple[str, str] | None = None  # (reason, started)
        self._first = True

    async def run(self) -> None:
        version: str | None = None
        failures = denials = 0
        while True:
            try:
                if version is None:
                    version = await self._relist()
                    self._resumed()
                    failures = denials = 0
                started = time.monotonic()
                response = await self.api.open(
                    self.call,
                    self.namespace,
                    watch=True,
                    resource_version=version,
                    allow_watch_bookmarks=True,
                    timeout_seconds=WATCH_SECONDS,
                    read_timeout=WATCH_SECONDS + 30,
                    **self.params,
                )
                self._resumed()
                failures = denials = 0
                try:
                    async for line in lines(response):
                        if line is None:
                            self.on_gap("watch", "OversizedObject", self.kind, self.namespace)
                            continue
                        version = self._event(line) or version
                        await asyncio.sleep(0)
                finally:
                    response.close()
                if time.monotonic() - started < 1:
                    await asyncio.sleep(1)  # do not spin on a server that ends watches at once
                continue
            except asyncio.CancelledError:
                raise
            except ApiError as exc:
                error = exc
            except Exception:  # noqa: BLE001 - broken stream or unparsable data
                error = ApiError(Category.CONNECTION)

            if error.category is Category.EXPIRED:
                version = None
                self.on_gap("watch", error.category.value, self.kind, self.namespace,
                            started=self.now(), ended=self.now())
                continue
            if error.category is Category.FORBIDDEN and not self._first and denials < FORBIDDEN_RETRIES:
                denials += 1
                error = ApiError(Category.CONNECTION)  # listed before: probably not a lasting refusal
            if error.category in (Category.FORBIDDEN, Category.NOT_FOUND):
                self._give_up(error.category, error.category.value)
                return
            failures += 1
            if self._gap is None:
                self._gap = (error.category.value, self.now())
                self.on_gap("watch", self._gap[0], self.kind, self.namespace, started=self._gap[1])
            if failures >= MAX_FAILURES:
                self._give_up(error.category, "RetriesExhausted")
                return
            await asyncio.sleep(backoff(failures, error.retry_after))

    def _give_up(self, category: Category, reason: str) -> None:
        self.stopped = category
        self.on_gap("watch", reason, self.kind, self.namespace, started=self.now(), unavailable=True)
        self.listed.set()

    def _resumed(self) -> None:
        if self._gap:
            reason, started = self._gap
            self.on_gap("watch", reason, self.kind, self.namespace, started=started, ended=self.now(), count=0)
            self._gap = None
        self.listed.set()

    async def _relist(self) -> str:
        seen: dict[str, dict[str, Any]] = {}
        token = None
        while True:
            params: dict[str, Any] = {**self.params, "limit": PAGE}
            if token:
                params["_continue"] = token
            response = await self.api.open(self.call, self.namespace, total_timeout=30, **params)
            page = await read_json(response)
            for item in page.get("items") or []:
                uid = item["metadata"]["uid"]
                seen[uid] = self._identity(item)
                # EXISTING: already there the first time we looked
                self.on_object(self.kind, self.namespace, "EXISTING" if self._first else "ADDED", item)
                await asyncio.sleep(0)
            metadata = page.get("metadata") or {}
            token = metadata.get("continue")
            if not token:
                break
            if len(seen) >= MAX_OBJECTS:
                self.on_gap("watch", "ObjectLimit", self.kind, self.namespace)
                break
        for uid in set(self._known) - set(seen):  # deleted while we were not watching
            self.on_object(self.kind, self.namespace, "DELETED", self._known[uid])
        self._known = seen
        self._first = False
        return str(metadata.get("resourceVersion", ""))

    @staticmethod
    def _identity(item: dict[str, Any]) -> dict[str, Any]:
        metadata = item["metadata"]
        keep = ("name", "uid", "namespace", "ownerReferences")
        return {"metadata": {k: metadata[k] for k in keep if k in metadata}}

    def _event(self, line: bytes) -> str | None:
        event = json.loads(line)
        change, item = event["type"], event["object"]
        if change == "ERROR":
            raise ApiError.from_status(int(item.get("code") or 500))
        version = item["metadata"].get("resourceVersion")
        if change != "BOOKMARK":
            uid = item["metadata"]["uid"]
            if change == "DELETED":
                self._known.pop(uid, None)
            elif uid in self._known or len(self._known) < MAX_OBJECTS:
                self._known[uid] = self._identity(item)
            self.on_object(self.kind, self.namespace, change, item)
        return str(version) if version else None
