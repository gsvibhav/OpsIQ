"""A scripted API server on localhost, for failures a real cluster will not produce on demand."""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

from aiohttp import web

RESOURCES = ("pods", "events", "deployments", "replicasets", "statefulsets", "daemonsets", "jobs")


def stamp(index=0, *, ahead=0):
    return (datetime.now(timezone.utc) + timedelta(seconds=ahead)).strftime("%Y-%m-%dT%H:%M:%S.") + f"{index:09d}Z"


def pod(name, containers=("app",), *, restarts=0, state=None, namespace="ns", last=None):
    statuses = []
    for c in containers:
        item = {"name": c, "restartCount": restarts, "ready": True, "image": "busybox:1.36",
                "state": state or {"running": {"startedAt": "2030-01-01T00:00:00Z"}}}
        if last:
            item["lastState"] = last
        statuses.append(item)
    return {
        "metadata": {"name": name, "uid": f"uid-{name}", "namespace": namespace, "resourceVersion": "1",
                     "creationTimestamp": "2030-01-01T00:00:00Z"},
        "spec": {"containers": [{"name": c, "env": [{"name": "K", "value": "CANARY-ENV-VALUE"}]} for c in containers]},
        "status": {"phase": "Running", "containerStatuses": statuses},
    }


class FakeApi:
    def __init__(self):
        self.objects = {r: [] for r in RESOURCES}
        self.failures = defaultdict(list)  # resource or "log" -> [(status, headers) | None]
        self.logs = defaultdict(list)  # (pod, container) -> [(chunks, ending)] one per connection
        self.watch_scripts = defaultdict(list)  # resource -> [list of events | "drop"]
        self.requests = []  # (resource, params, monotonic)
        self.hooks = {}  # (resource, nth request) -> callable run before answering

    def count(self, resource, **params):
        return sum(1 for r, p, _ in self.requests if r == resource and all(p.get(k) == v for k, v in params.items()))

    async def __aenter__(self):
        app = web.Application()
        app.router.add_get("/{tail:.*}", self._handle)
        self.runner = web.AppRunner(app, shutdown_timeout=0.2)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *exc):
        await self.runner.cleanup()

    def kubeconfig(self, folder, user=None):
        path = folder / "kubeconfig"
        path.write_text(json.dumps({
            "apiVersion": "v1", "kind": "Config", "current-context": "c",
            "clusters": [{"name": "c", "cluster": {"server": f"http://127.0.0.1:{self.port}"}}],
            "users": [{"name": "u", "user": user or {"token": "synthetic-token"}}],
            "contexts": [{"name": "c", "context": {"cluster": "c", "user": "u"}}],
        }))
        return str(path)

    async def _handle(self, request):
        parts = request.path.strip("/").split("/")
        params = {k: v[0] for k, v in parse_qs(request.query_string).items()}
        is_log = parts[-1] == "log"
        resource = "log" if is_log else parts[-1]
        if is_log:
            params["pod"] = parts[-2]
        self.requests.append((resource, params, asyncio.get_running_loop().time()))
        self.hooks.pop((resource, self.count(resource)), lambda: None)()
        if self.failures[resource]:
            failure = self.failures[resource].pop(0)
            if failure:
                status, headers = failure
                return web.json_response({"code": status, "message": "CANARY-ERROR-BODY"}, status=status,
                                         headers=headers)
        if is_log:
            return await self._log(request, params)
        if params.get("watch") in ("True", "true"):
            return await self._watch(request, resource)
        return web.json_response({"items": self.objects[resource], "metadata": {"resourceVersion": "10"}})

    async def _stream(self, request):
        response = web.StreamResponse()
        response.enable_chunked_encoding()
        await response.prepare(request)
        return response

    async def _watch(self, request, resource):
        response = await self._stream(request)
        script = self.watch_scripts[resource].pop(0) if self.watch_scripts[resource] else []
        if script == "drop":
            request.transport.close()
            return response
        with contextlib.suppress(ConnectionError):
            for event in script:
                await response.write((json.dumps(event) + "\n").encode())
            await asyncio.sleep(30)
        return response

    async def _log(self, request, params):
        key = (params["pod"], params.get("container"))
        if params.get("previous") == "True":
            key += ("previous",)
        elif "follow" not in params:
            key += ("read",)
        queue = self.logs[key]
        idle = "hang" if "follow" in params else "eof"
        chunks, ending = queue.pop(0) if queue else ([], idle)
        response = await self._stream(request)
        with contextlib.suppress(ConnectionError):
            for chunk in chunks:
                await response.write(chunk.encode() if isinstance(chunk, str) else chunk)
                await asyncio.sleep(0.01)
            if ending == "drop":
                await asyncio.sleep(0.2)
                request.transport.close()
            elif ending == "hang":
                await asyncio.sleep(30)
        return response
