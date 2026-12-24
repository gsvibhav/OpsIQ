"""Placeholder backend until Kubernetes observation arrives in M3."""

from __future__ import annotations

from .protocol import Health, ObservationSpec, Summary


class StubObservation:
    async def start(self, spec: ObservationSpec) -> None:
        return None

    async def command_finished(self, exit_code: int) -> None:
        return None

    async def finish(self, budget: float) -> Summary:
        return Summary(Health.UNKNOWN, ("not_implemented",))


def create() -> StubObservation:
    return StubObservation()
