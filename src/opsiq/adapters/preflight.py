"""Run a read-only rendering command beside the deployment: ``helm template`` or ``kubectl kustomize``.

Bounded in time and output, no standard input, error output discarded (it can
quote values). The result stays in memory. It is advisory: the real deployment
can render differently.
"""

from __future__ import annotations

import asyncio
import contextlib

TIMEOUT = 10.0
MAX_OUTPUT = 16 * 1024 * 1024


class PreflightFailed(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


async def render(argv: list[str], timeout: float = TIMEOUT) -> str:
    try:
        process = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except (OSError, ValueError):
        raise PreflightFailed("preflight_failed") from None
    # It stays in the observer's process group, so anything it starts dies with the observer.
    output = bytearray()

    async def collect() -> int:
        assert process.stdout
        while chunk := await process.stdout.read(65536):
            output.extend(chunk)
            if len(output) > MAX_OUTPUT:
                raise PreflightFailed("preflight_too_large")
        return await process.wait()

    try:
        code = await asyncio.wait_for(collect(), timeout)
    except asyncio.TimeoutError:
        raise PreflightFailed("preflight_timeout") from None
    finally:
        if process.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                process.kill()
    if code != 0:
        raise PreflightFailed("preflight_failed")
    return output.decode("utf-8", errors="replace")


def helm_template(executable: str, release: str, chart: str, namespace: str, args: tuple[str, ...], *,
                  upgrade: bool, kube_version: str | None) -> list[str]:
    argv = [executable, "template", release, chart, "--namespace", namespace, *args]
    if upgrade:
        argv.append("--is-upgrade")
    if kube_version:
        argv.append(f"--kube-version={kube_version}")
    return argv
