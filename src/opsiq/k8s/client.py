"""Kubeconfig authentication, credential refresh and rate-limited GET requests.

Only list, watch and log reads are exposed. The user's kubeconfig is never written.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import time
from collections.abc import Awaitable, Callable
from typing import Any

import aiohttp
from kubernetes_asyncio import client, config
from kubernetes_asyncio.config import kube_config

from ..security import yamlsafe
from .errors import ApiError, Category

REFRESH_SECONDS = 60.0
AUTH_TIMEOUT = 20.0  # credential plug-ins have no timeout of their own
MAX_RELOADS = 20
MAX_KUBECONFIG_BYTES = 4 * 1024 * 1024
LOG_READ_BUFFER = 16 * 1024  # per stream; the client's default is 2 MiB


class TokenBucket:
    def __init__(self, rate: float, burst: int) -> None:
        self.rate, self.burst = rate, burst
        self._tokens = float(burst)
        self._at = time.monotonic()
        self._paused_until = 0.0

    def pause(self, seconds: float) -> None:
        self._paused_until = max(self._paused_until, time.monotonic() + seconds)

    async def take(self) -> None:
        while True:
            now = time.monotonic()
            self._tokens = min(self.burst, self._tokens + (now - self._at) * self.rate)
            self._at = now
            if now >= self._paused_until and self._tokens >= 1:
                self._tokens -= 1
                return
            await asyncio.sleep(max(self._paused_until - now, (1 - self._tokens) / self.rate, 0.01))


class Api:
    def __init__(
        self,
        kubeconfig: str | None,
        context: str | None,
        *,
        watch_connections: int = 40,
        log_connections: int = 60,
        refresh_seconds: float = REFRESH_SECONDS,
    ) -> None:
        self._kubeconfig, self._context = kubeconfig, context
        self._sizes = (watch_connections, log_connections)
        self._refresh_seconds = refresh_seconds
        self._clients: list[Any] = []
        self._tasks: list[asyncio.Task[None]] = []
        self._config: Any = None
        self._loader: Any = None
        self._lock = asyncio.Lock()
        self._opening = asyncio.Semaphore(10)  # requests waiting for response headers
        self._bucket = TokenBucket(rate=10, burst=40)
        self._generation = 0
        self.reloads = 0
        self.refresh_failures = 0

    async def connect(self) -> None:
        logging.disable(logging.CRITICAL)  # the library logs plug-in output, which may hold credentials
        self._config = client.Configuration()
        await self._load()
        watch_size, log_size = self._sizes
        for size in (watch_size, log_size):
            self._config.connection_pool_maxsize = size
            self._clients.append(client.ApiClient(configuration=self._config))
        # private attribute: keeps 50+ log streams from buffering 2 MiB each
        self._clients[1].rest_client.pool_manager._read_bufsize = LOG_READ_BUFFER
        watch_client, log_client = self._clients
        self.core = client.CoreV1Api(watch_client)
        self.apps = client.AppsV1Api(watch_client)
        self.batch = client.BatchV1Api(watch_client)
        self.logs = client.CoreV1Api(log_client)
        self.version = client.VersionApi(watch_client)
        self._tasks.append(asyncio.create_task(self._refresh()))

    def _check_files(self) -> None:
        """The library parses these files with no limits of its own, so they are checked first."""
        listed = self._kubeconfig or kube_config.KUBE_CONFIG_DEFAULT_LOCATION
        for path in map(os.path.expanduser, filter(None, listed.split(os.pathsep))):
            if not os.path.exists(path):
                continue
            if not os.path.isfile(path) or os.path.getsize(path) > MAX_KUBECONFIG_BYTES:
                raise yamlsafe.UnsafeYaml
            with open(path, "rb") as handle:
                yamlsafe.check(handle.read(MAX_KUBECONFIG_BYTES))

    async def _load(self) -> None:
        try:
            self._check_files()
            self._loader = await asyncio.wait_for(
                config.load_kube_config(
                    config_file=self._kubeconfig,
                    context=self._context,
                    client_configuration=self._config,
                    persist_config=False,
                ),
                AUTH_TIMEOUT,
            )
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - messages can carry plug-in output
            raise ApiError(Category.UNAUTHORIZED) from None

    async def _refresh(self) -> None:
        """Renew expiring exec and GCP tokens before requests start failing."""
        while True:
            await asyncio.sleep(self._refresh_seconds)
            try:
                async with self._lock:
                    user = self._loader._user or {}
                    if "exec" in user:
                        await asyncio.wait_for(self._loader.load_from_exec_plugin(), AUTH_TIMEOUT)
                    elif self._loader.provider == "gcp":
                        await asyncio.wait_for(self._loader.load_gcp_token(), AUTH_TIMEOUT)
                    else:
                        continue
                    self._config.api_key["BearerToken"] = self._loader.token
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - the next 401 triggers a full reload
                self.refresh_failures += 1

    async def reload(self, seen_generation: int) -> None:
        """Read the kubeconfig again after a 401. Concurrent callers share one reload."""
        async with self._lock:
            if seen_generation != self._generation:
                return
            if self.reloads >= MAX_RELOADS:
                raise ApiError(Category.UNAUTHORIZED, 401)
            self.reloads += 1
            await self._load()
            self._generation += 1

    async def open(
        self,
        call: Callable[..., Awaitable[Any]],
        *args: Any,
        read_timeout: float | None = 30.0,
        total_timeout: float | None = None,
        **kwargs: Any,
    ) -> aiohttp.ClientResponse:
        """Issue one GET and return the unread response. A 401 is retried once after a reload."""
        timeout = aiohttp.ClientTimeout(total=total_timeout, sock_connect=10, sock_read=read_timeout)
        for attempt in (0, 1):
            await self._bucket.take()
            generation = self._generation
            try:
                async with self._opening:
                    response = await asyncio.wait_for(
                        call(*args, _preload_content=False, _request_timeout=timeout, **kwargs), 30
                    )
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - connection errors can include URLs and headers
                raise ApiError(Category.CONNECTION) from None
            if response.status < 300:
                return response  # type: ignore[no-any-return]
            error = ApiError.from_status(response.status, response.headers.get("Retry-After"))
            response.close()
            if error.category is Category.UNAUTHORIZED and attempt == 0:
                await self.reload(generation)
                continue
            if error.category is Category.THROTTLED:
                self._bucket.pause(error.retry_after or 1.0)
            raise error
        raise ApiError(Category.UNAUTHORIZED, 401)

    async def close(self) -> None:
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        for api_client in self._clients:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(api_client.close(), 1)
