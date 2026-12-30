"""Lifecycle of one observed command.

Invariant: nothing that happens to the observer changes whether, how or with
what result the command runs. The one exception is the opt-in health gate.
"""

from __future__ import annotations

import contextlib
import os
import stat
import time
from collections.abc import Sequence
from dataclasses import dataclass, field

from ..adapters.detect import Unsupported, parse
from ..observer.protocol import Health, ObservationSpec, Summary
from ..security import sanitize_text
from .command import Signals, reserve_standard_fds, restore_child_status, spawn
from .observer_host import ObserverHost

UNHEALTHY_EXIT = 3
MAX_STDIN_BYTES = 1024 * 1024
DEFAULT_BACKEND = "opsiq.observer.kube:create"
_NOTES = {
    "not_implemented": "Kubernetes observation is not implemented yet",
    "no_scope": "give --namespace and --selector to observe it anyway",
    "unsupported_command": "not a supported deployment command; it runs unchanged and is not analysed",
    "unsupported_arguments": "the command's arguments were not fully understood, so its target was not guessed",
    "not_a_deployment": "the command changes nothing in a cluster (dry run or help)",
    "generated_name": "the release name is generated, so its resources cannot be identified",
    "target_unresolved": "the command's cluster and namespace could not be resolved; nothing was observed",
    "target_override": "the command overrides the cluster endpoint and it cannot be verified; nothing was observed",
    "target_conflict": "the observer would read a different cluster or namespace than the command; nothing observed",
    "preflight_disabled": "rendering is disabled; attribution is less certain",
    "preflight_remote": "remote sources are not rendered without --preflight-remote; attribution is less certain",
    "preflight_credentials": "rendering was skipped so as not to repeat credentials; attribution is less certain",
    "preflight_sensitive_values": "rendering was skipped so as not to repeat sensitive values; "
                                  "attribution is less certain",
    "cause_unconfirmed": "the command failed; listed workloads are possible causes, none is a confirmed root cause",
    "failure_uncorroborated": "nothing observed shows why the command failed; changes seen may be another run's",
    "identity_from_kubeconfig": "observing with the kubeconfig's credentials, not those given to the command",
    "stdin_not_inspectable": "standard input was not read; its resources cannot be identified",
    "url_manifest": "manifests given as URLs were not fetched",
    "manifests_unreadable": "some manifests could not be read",
    "manifests_not_rereadable": "a manifest source can only be read once and was left to the command",
    "manifests_too_large": "the manifests exceed the inspection limit",
    "manifests_too_complex": "some YAML was too complex to inspect safely and was not analysed",
    "manifest_selector": "the command's label selector is too complex to apply to the manifests",
    "no_workloads": "no workload could be identified, so no application evidence was collected",
    "preflight_skipped": "rendering was skipped; attribution is less certain",
    "preflight_failed": "rendering failed; attribution is less certain",
    "preflight_timeout": "rendering timed out; attribution is less certain",
    "templates_unverified": "the command reuses earlier values, so templates were not compared",
    "namespace_limit": "only the first five namespaces were observed",
    "ambiguous_attribution": "some workloads are ambiguous: they are possible causes, not confirmed ones",
    "nothing_attributed": "no observed workload could be attributed to this command",
    "report_failed": "no report could be produced; the evidence is in the run directory",
    "output_unavailable": "the output directory could not be used; nothing was recorded",
    "output_degraded": "some evidence could not be written",
    "auth_failed": "cluster authentication failed; evidence is incomplete",
    "cluster_unreachable": "the cluster could not be reached; evidence is incomplete",
    "forbidden": "the cluster refused some reads (RBAC); evidence is incomplete",
    "memory_limit": "observer memory limit reached; log collection stopped early",
    "log_gaps": "logs have gaps and must not be treated as complete",
    "log_time_unverified": "for pods already running, which lines date from this command could not be verified",
    "logs_not_collected": "application logs were not collected, as requested",
    "log_availability_unknown": "for some running containers it is unknown whether they wrote any log lines",
    "still_running": "containers were still running when observation ended; their later logs are not included",
    "observation_gaps": "observation was interrupted or partial",
}


@dataclass(frozen=True)
class Timings:
    startup_budget: float = 4.0  # hard limit on delay before the command starts
    ready_timeout: float = 3.0  # share of the budget the observer may use
    startup_margin: float = 0.5  # reserved for process start and clean-up
    heartbeat_timeout: float = 5.0
    finish_grace: float = 10.0  # on top of observe_timeout
    short_finish: float = 5.0  # after a signal, or if the observer never became ready
    failure_drain: float = 30.0  # time for rollback evidence after a failed command


@dataclass(frozen=True)
class Options:
    fail_on_unhealthy: bool = False
    facts_only: bool = False
    observe_timeout: float = 180.0
    backend: str = DEFAULT_BACKEND
    namespaces: tuple[str, ...] = ()
    selector: str = ""
    kubeconfig: str | None = None
    context: str | None = None
    output_dir: str | None = None
    timings: Timings = field(default_factory=Timings)
    preflight: bool = True
    preflight_remote: bool = False
    include_logs: bool = True
    show_excerpts: bool = False


@dataclass(frozen=True)
class Result:
    exit_code: int
    signal: int | None = None  # set when the wrapper should die by this signal


def say(message: str) -> None:
    """All OpsIQ diagnostics: stderr only, prefixed, and never able to fail the run."""
    with contextlib.suppress(OSError):
        os.write(2, f"[opsiq] {message}\n".encode("utf-8", "replace"))


def final_exit_code(command_code: int, fail_on_unhealthy: bool, health: Health) -> int:
    if fail_on_unhealthy and command_code == 0 and health is Health.UNHEALTHY:
        return UNHEALTHY_EXIT
    return command_code


def run(argv: Sequence[str], options: Options) -> Result:
    started = time.monotonic()
    reserve_standard_fds()
    restore_child_status()
    signals = Signals()
    signals.install()
    host: ObserverHost | None = None
    try:
        host = _start_observer(argv, options, started, signals)
        if signals.received:  # cancelled before the command started: do not start it
            say("interrupted during start-up; the command was not run")
            return Result(128 + signals.received[0], signals.received[0])
        return _run_command(list(argv), options, signals, host)
    finally:
        if host:
            with contextlib.suppress(Exception):
                host.close()
        signals.restore()


def _stdin_manifest(argv: Sequence[str]) -> str | None:
    """Copy of a manifest on standard input, only if reading it cannot disturb the command.

    A regular file can be read at a position without moving the shared offset. A
    pipe or terminal would be consumed, so it is never touched.
    """
    try:
        if not parse(tuple(argv)).reads_stdin or not stat.S_ISREG(os.fstat(0).st_mode):
            return None
        data = os.pread(0, MAX_STDIN_BYTES + 1, os.lseek(0, 0, os.SEEK_CUR))
    except (Unsupported, OSError):
        return None
    return data.decode("utf-8", errors="replace") if len(data) <= MAX_STDIN_BYTES else None


def _start_observer(argv: Sequence[str], options: Options, started: float, signals: Signals) -> ObserverHost | None:
    timings = options.timings
    deadline = started + min(timings.ready_timeout, timings.startup_budget - timings.startup_margin)
    host = None
    try:
        host = ObserverHost(options.backend)
        host.begin(
            ObservationSpec(
                tuple(argv), options.facts_only, options.observe_timeout, options.namespaces, options.selector,
                options.kubeconfig, options.context, options.output_dir, _stdin_manifest(argv),
                options.preflight, options.preflight_remote, options.include_logs,
                options.show_excerpts,
            ),
            deadline,
        )
        ready = host.wait_ready(deadline, lambda: bool(signals.received))
    except Exception as exc:  # noqa: BLE001
        say(f"observer could not be started ({type(exc).__name__}); running the command without observation")
        if host:
            host.close()
        return None
    if host.failure:
        detail = f" ({host.error})" if host.error else ""
        say(f"observer failed during start-up{detail}; running the command without observation")
        host.close()
        return None
    if not ready and not signals.received:
        say("observer was not ready within the start-up limit; running the command anyway, evidence may be incomplete")
    return host


def _run_command(argv: list[str], options: Options, signals: Signals, host: ObserverHost | None) -> Result:
    try:
        process = spawn(argv)
    except (OSError, ValueError) as exc:
        code = 127 if isinstance(exc, FileNotFoundError) else 126
        reason = "command not found" if code == 127 else "command cannot be executed"
        say(f"{reason}: {sanitize_text(argv[0]) or '(name withheld)'}")
        return Result(code)
    signals.attach(process.pid)
    raw = process.wait()
    signals.detach()
    died_by = -raw if raw < 0 else None
    code = 128 + died_by if died_by else raw

    summary = Summary()
    if host:
        try:
            summary = _finish(host, code, options, signals)
        except Exception as exc:  # noqa: BLE001
            say(f"diagnostics failed ({type(exc).__name__})")
    say(f"command exit code {code}; workload health: {summary.health.value}")

    result = final_exit_code(code, options.fail_on_unhealthy, summary.health)
    if result != code:
        say(f"workload is unhealthy; exiting {UNHEALTHY_EXIT} because --fail-on-unhealthy is set")
    elif options.fail_on_unhealthy and code == 0 and summary.health is Health.UNKNOWN:
        say("health is unknown, so --fail-on-unhealthy did not apply")
    return Result(result, died_by)


def _finish(host: ObserverHost, code: int, options: Options, signals: Signals) -> Summary:
    timings = options.timings
    seen = len(signals.received)
    host.poll()
    if seen or not host.ready:
        cap = timings.short_finish
        budget = cap - 1.0
    else:
        drain = options.observe_timeout if code == 0 else timings.failure_drain
        cap = timings.finish_grace + drain
        budget = drain + timings.finish_grace / 2
    host.command_finished(code, max(0.0, budget))
    state = host.wait_done(cap, timings.heartbeat_timeout, lambda: len(signals.received) > seen)
    host.close()
    if host.run_id:
        base = options.output_dir or "~/.opsiq/runs"
        shown = sanitize_text(f"{base.rstrip('/')}/{host.run_id}") or host.run_id
        gaps = f" ({host.summary.gaps} recorded gaps)" if host.summary else " (incomplete)"
        say(f"evidence: {shown}{gaps}")
    if state == "completed" and host.summary:
        matched, probable, ambiguous = host.summary.attribution
        if matched or probable or ambiguous:
            say(f"workloads attributed: {matched} matched, {probable} probable, {ambiguous} ambiguous")
        for note in host.summary.notes:
            say(_NOTES.get(note, note))
        for line in host.summary.report:
            say(str(sanitize_text(line) or "(line withheld)"))
        return host.summary
    say({
        "failed": f"observer failed ({host.error}); no diagnostics",
        "crashed": "observer stopped unexpectedly; no diagnostics",
        "hung": "observer stopped responding and was terminated; no diagnostics",
        "timeout": "observer exceeded its shutdown limit and was terminated",
        "cancelled": "observation cancelled by a further signal",
    }[state])
    return Summary()
