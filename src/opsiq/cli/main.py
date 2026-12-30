"""Command line entry point."""

from __future__ import annotations

import contextlib
import os
import re
import resource
import signal
import sys
from collections.abc import Sequence

import click

from .. import __version__
from ..runner import Options, Result, Timings, run
from ..runner.run import DEFAULT_BACKEND


class _AfterDoubleDash(click.Command):
    """Everything after the first ``--`` belongs to the command, untouched."""

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        if "--" in args:
            cut = args.index("--")
            ctx.meta["command"], args = args[cut + 1 :], args[:cut]
        rest = super().parse_args(ctx, args)
        if not ctx.resilient_parsing and not ctx.meta.get("command"):
            raise click.UsageError("put the command to run after --", ctx)
        return rest


def _namespaces(ctx: click.Context, param: click.Parameter, value: tuple[str, ...]) -> tuple[str, ...]:
    if len(value) > 5 or not all(re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", v) for v in value):
        raise click.BadParameter("give at most five valid namespace names", ctx, param)
    return tuple(dict.fromkeys(value))


@click.group()
@click.version_option(__version__, prog_name="opsiq")
def cli() -> None:
    """Kubernetes deployment intelligence."""


@cli.command(cls=_AfterDoubleDash, options_metavar="[OPTIONS] -- COMMAND...")
@click.option("--fail-on-unhealthy", is_flag=True, help="Exit 3 if the command succeeds but workloads are unhealthy.")
@click.option("--no-logs", is_flag=True, envvar="OPSIQ_NO_LOGS", help="Collect no application logs.")
@click.option("--facts-only", is_flag=True, help="Collect no application logs or free-text messages.")
@click.option("--show-excerpts", is_flag=True, envvar="OPSIQ_SHOW_EXCERPTS",
              help="Also print log lines and probe output to the terminal (CI job logs keep them).")
@click.option("--observe-timeout", type=click.FloatRange(0, 3600), default=180.0, show_default=True,
              help="Seconds to keep observing after a successful command.")
@click.option("--namespace", "-n", "namespaces", multiple=True, callback=_namespaces,
              help="Override the namespaces observed. Repeatable.")
@click.option("--selector", "-l", default="", help="Override: observe what matches this label selector.")
@click.option("--kubeconfig", type=click.Path(dir_okay=False), help="Kubeconfig file (default: as kubectl).")
@click.option("--kube-context", help="Kubeconfig context (default: the current one).")
@click.option("--no-preflight", is_flag=True, envvar="OPSIQ_NO_PREFLIGHT",
              help="Never run helm template or kubectl kustomize.")
@click.option("--preflight-remote", is_flag=True, envvar="OPSIQ_PREFLIGHT_REMOTE",
              help="Also render repository, OCI and other remote sources (not yet validated).")
@click.option("--output-dir", type=click.Path(file_okay=False), help="Where evidence is written [~/.opsiq/runs].")
@click.pass_context
def observe(
    ctx: click.Context,
    fail_on_unhealthy: bool,
    no_logs: bool,
    facts_only: bool,
    show_excerpts: bool,
    observe_timeout: float,
    namespaces: tuple[str, ...],
    selector: str,
    kubeconfig: str | None,
    kube_context: str | None,
    output_dir: str | None,
    no_preflight: bool,
    preflight_remote: bool,
) -> None:
    """Run COMMAND unchanged and observe the deployment it performs."""
    defaults = ctx.obj
    options = Options(
        fail_on_unhealthy, facts_only, observe_timeout, defaults["backend"], namespaces, selector,
        kubeconfig, kube_context, output_dir, defaults["timings"], not no_preflight, preflight_remote, not no_logs,
        show_excerpts,
    )
    defaults["result"] = run(ctx.meta["command"], options)


def _die_like_the_command(signum: int) -> None:
    """End by the same signal, so the caller sees what it would have seen without us."""
    with contextlib.suppress(OSError, ValueError):
        resource.setrlimit(resource.RLIMIT_CORE, (0, resource.getrlimit(resource.RLIMIT_CORE)[1]))
    with contextlib.suppress(OSError, ValueError):
        signal.signal(signum, signal.SIG_DFL)
    os.kill(os.getpid(), signum)


def main(args: Sequence[str] | None = None, *, backend: str = DEFAULT_BACKEND, timings: Timings | None = None) -> None:
    """``backend`` and ``timings`` exist for tests; they are not user options."""
    obj: dict[str, object] = {"backend": backend, "timings": timings or Timings()}
    try:
        status = cli.main(args=None if args is None else list(args), prog_name="opsiq", obj=obj, standalone_mode=False)
    except click.ClickException as exc:
        exc.show()
        sys.exit(exc.exit_code)
    except (click.Abort, KeyboardInterrupt):
        sys.exit(130)
    result = obj.get("result")
    if not isinstance(result, Result):
        sys.exit(status if isinstance(status, int) else 0)
    if result.signal:
        _die_like_the_command(result.signal)
    sys.exit(result.exit_code)
