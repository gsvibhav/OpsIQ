"""Recognise supported Helm and kubectl commands from their argument vector.

Pure and stdlib-only: the wrapper imports it too. Anything not fully understood is
reported as unsupported; a guess could point observation at the wrong target.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass

from ..security.redact import has_token_format

HELM_NAMES = {"helm", "helm3", "helm4"}
KUBECTL_NAMES = {"kubectl"}


def _words(text: str) -> frozenset[str]:
    return frozenset(text.split())


_KUBE_VALUE = _words(
    "as as-group as-uid cache-dir certificate-authority client-certificate client-key cluster context kubeconfig "
    "namespace password profile profile-output request-timeout server tls-server-name token user username v vmodule "
    "log-flush-frequency filename kustomize selector field-manager grace-period output prune-allowlist "
    "prune-whitelist template timeout subresource applyset"
)
_KUBE_BOOL = _words(
    "insecure-skip-tls-verify match-server-version warnings-as-errors disable-compression recursive server-side force "
    "force-conflicts prune wait all overwrite openapi-patch save-config show-managed-fields "
    "allow-missing-template-keys help"
)
_KUBE_OPTIONAL = _words("dry-run cascade validate")  # a value only with "="
_KUBE_SHORT = {"n": "namespace", "f": "filename", "k": "kustomize", "R": "recursive", "l": "selector",
               "o": "output", "s": "server", "v": "v", "h": "help"}

_HELM_VALUE = _words(
    "kube-context kubeconfig namespace kube-apiserver kube-as-group kube-as-user kube-ca-file kube-tls-server-name "
    "kube-token burst-limit qps registry-config repository-cache repository-config content-cache color colour values "
    "set set-string set-file set-json set-literal version repo timeout username password ca-file cert-file key-file "
    "keyring name-template description output post-renderer post-renderer-args history-max labels"
)
_HELM_BOOL = _words(
    "kube-insecure-skip-tls-verify debug atomic rollback-on-failure cleanup-on-fail create-namespace "
    "dependency-update devel disable-openapi-validation enable-dns force force-replace force-conflicts generate-name "
    "hide-notes hide-secret install no-hooks pass-credentials plain-http render-subchart-notes replace "
    "reset-then-reuse-values reset-values reuse-values skip-crds skip-schema-validation take-ownership verify "
    "wait-for-jobs insecure-skip-tls-verify help"
)
_HELM_OPTIONAL = _words("dry-run wait server-side")
_HELM_SHORT = {"n": "namespace", "f": "values", "i": "install", "g": "generate-name", "o": "output", "l": "labels",
               "h": "help"}

# flags that change who is asking, not where
_KUBE_IDENTITY = _words("token user username password client-certificate client-key as as-group as-uid")
_HELM_IDENTITY = _words("kube-token kube-as-user kube-as-group")

_VALUE_FLAGS = _words("values set set-string set-file set-json set-literal")
# the only other arguments ever repeated to the renderer, and only for a remote chart
_REMOTE_PASS = _words(
    "version repo devel verify keyring insecure-skip-tls-verify plain-http registry-config repository-cache "
    "repository-config content-cache"
)
_CREDENTIAL_FLAGS = _words("username password ca-file cert-file key-file pass-credentials")
_SENSITIVE_SET = re.compile(r"(?i)pass|pwd|secret|token|key|cred|auth|cert|conn|dsn|sas|private|licen[cs]e|webhook")
_SET_KEY = re.compile(r"""([A-Za-z0-9_.\[\]\\-]+)["']?\s*[=:]""")  # names, not values
_URL_HOST = re.compile(r"""://[^/\s,?"']*""")  # "host:port" is not a name and a value
_URL_LOGIN = re.compile(r"://[^/\s@]+@")


class Unsupported(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Command:
    tool: str  # "helm" or "kubectl"
    verb: str
    executable: str
    namespace: str | None = None
    context: str | None = None
    kubeconfig: str | None = None
    server: str | None = None  # an explicit API endpoint
    cluster: str | None = None  # another kubeconfig cluster than the context's
    unverifiable_target: bool = False  # e.g. a TLS server name: where it lands cannot be compared
    identity_override: bool = False
    # helm
    release: str | None = None
    chart: str | None = None
    rollback: bool = False
    preflight_args: tuple[str, ...] = ()
    preflight_skip: str | None = None
    remote: bool = False  # rendering would fetch something
    credentials: bool = False  # the command passes repository or registry credentials
    templates_reliable: bool = True
    upgrade: bool = False
    # kubectl
    files: tuple[str, ...] = ()
    kustomize: str | None = None
    recursive: bool = False
    selector: str | None = None

    @property
    def reads_stdin(self) -> bool:
        return self.tool == "kubectl" and any(f in ("-", "/dev/stdin") for f in self.files)


Flags = list[tuple[str, str | None]]


def _parse(args: list[str], values: frozenset[str], bools: frozenset[str], optional: frozenset[str],
           short: dict[str, str], verbs: frozenset[str]) -> tuple[list[str], Flags]:
    """A subset of pflag. An unknown flag without "=" is ambiguous: it may take the next argument."""
    positionals: list[str] = []
    flags: Flags = []
    index = 0

    def take() -> str:
        nonlocal index
        index += 1
        if index >= len(args):
            raise Unsupported("unsupported_arguments")
        return args[index]

    while index < len(args):
        arg = args[index]
        if arg == "--":
            positionals += args[index + 1 :]
            break
        if arg.startswith("--"):
            name, eq, value = arg[2:].partition("=")
            if eq:
                flags.append((name, value))
            elif name in values:
                flags.append((name, take()))
            elif name in bools or name in optional:
                flags.append((name, None))
            else:
                raise Unsupported("unsupported_arguments")
        elif arg.startswith("-") and len(arg) > 1:
            rest = arg[1:]
            while rest:
                short_name, rest = rest[0], rest[1:]
                if short_name not in short:
                    raise Unsupported("unsupported_arguments")
                name = short[short_name]
                if name in values:
                    value = rest[1:] if rest.startswith("=") else rest
                    flags.append((name, value if rest else take()))
                    break
                if rest.startswith("="):
                    flags.append((name, rest[1:]))
                    break
                flags.append((name, None))
        else:
            positionals.append(arg)
            if len(positionals) == 1 and arg not in verbs:
                raise Unsupported("unsupported_command")
        index += 1
    if not positionals or positionals[0] not in verbs:
        raise Unsupported("unsupported_command")
    return positionals, flags


def _on(flags: Flags, name: str) -> bool:
    return any(n == name and (v is None or v.lower() not in ("false", "0", "f")) for n, v in flags)


def _last(flags: Flags, name: str) -> str | None:
    found = [v for n, v in flags if n == name]
    return found[-1] if found else None


def _is_dry_run(flags: Flags) -> bool:
    return any(n == "dry-run" and (v or "client").lower() not in ("none", "false") for n, v in flags)


def _local(path: str) -> bool:
    return "://" not in path


def _consumable(path: str) -> bool:
    """True if reading the file here could take data away from the command."""
    if path == "-" or path.startswith(("/dev/", "/proc/")):
        return True
    try:
        return os.path.exists(path) and not os.path.isfile(path)
    except (OSError, ValueError):
        return True


def target_hints(argv: tuple[str, ...], environ: dict[str, str] | None = None) -> Command | None:
    """Where a helm or kubectl command that is not otherwise understood is pointed."""
    environ = dict(os.environ) if environ is None else environ
    name = os.path.basename(argv[0]) if argv else ""
    if name not in HELM_NAMES | KUBECTL_NAMES:
        return None
    helm = name in HELM_NAMES
    names = {"--kubeconfig": "kubeconfig"}
    if helm:
        names |= {"--kube-context": "context", "--kube-apiserver": "server", "--kube-tls-server-name": "tls"}
    else:
        names |= {"--context": "context", "--server": "server", "-s": "server", "--cluster": "cluster",
                  "--tls-server-name": "tls"}
    found: dict[str, str] = {}
    args = list(argv[1:])
    for index, arg in enumerate(args):
        if arg == "--":
            break
        flag, eq, value = arg.partition("=")
        if not helm and arg.startswith("-s") and len(arg) > 2:
            flag, eq, value = "-s", "=", arg[2:].removeprefix("=")
        if flag in names:
            found[names[flag]] = value if eq else (args[index + 1] if index + 1 < len(args) else "")
    if helm:
        for key, variable in (("context", "HELM_KUBECONTEXT"), ("server", "HELM_KUBEAPISERVER"),
                              ("tls", "HELM_KUBETLS_SERVER_NAME")):
            if environ.get(variable):
                found.setdefault(key, environ[variable])
    return Command(
        tool="helm" if helm else "kubectl", verb="", executable=argv[0], context=found.get("context"),
        kubeconfig=found.get("kubeconfig"), server=found.get("server"), cluster=found.get("cluster"),
        unverifiable_target="tls" in found,
    )


def parse(argv: tuple[str, ...], environ: dict[str, str] | None = None) -> Command:
    environ = dict(os.environ) if environ is None else environ
    name = os.path.basename(argv[0]) if argv else ""
    if name in HELM_NAMES:
        return _helm(argv[0], list(argv[1:]), environ)
    if name in KUBECTL_NAMES:
        return _kubectl(argv[0], list(argv[1:]))
    raise Unsupported("unsupported_command")


def _helm(executable: str, args: list[str], environ: dict[str, str]) -> Command:
    positionals, flags = _parse(args, _HELM_VALUE, _HELM_BOOL, _HELM_OPTIONAL, _HELM_SHORT,
                                frozenset({"install", "upgrade"}))
    if _on(flags, "help") or _is_dry_run(flags):
        raise Unsupported("not_a_deployment")
    verb, names = positionals[0], positionals[1:]
    generated = verb == "install" and _on(flags, "generate-name")
    template_name = _last(flags, "name-template")
    release: str | None
    if generated or (template_name is not None and len(names) == 1):
        if len(names) != 1:
            raise Unsupported("unsupported_arguments")
        raise Unsupported("generated_name")
    if len(names) != 2 or not re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,51}[a-z0-9])?", names[0]):
        raise Unsupported("unsupported_arguments")
    release, chart = names

    skip = None
    if _last(flags, "post-renderer"):
        skip = "post_renderer"
    elif _on(flags, "dependency-update"):
        skip = "dependency_update"  # it writes into the chart directory
    for flag, value in flags:
        if flag == "values" and value is not None:
            if any(_local(part) and _consumable(part) for part in value.split(",")):
                skip = "values_not_rereadable"
        elif flag == "set-file" and value is not None:
            if any(_local(p := part.partition("=")[2]) and _consumable(p) for part in value.split(",")):
                skip = "values_not_rereadable"

    repo = _last(flags, "repo")
    local = not repo and _local(chart) and (
        os.path.isfile(os.path.join(chart, "Chart.yaml")) or (chart.endswith(".tgz") and os.path.isfile(chart)))
    remote = not local
    credentials = any(n in _CREDENTIAL_FLAGS for n, _ in flags) or any(
        _URL_LOGIN.search(v) for v in (chart, repo or ""))
    for flag, value in flags:
        if value is None:
            continue
        if flag in ("set", "set-string", "set-json", "set-literal"):
            names = _SET_KEY.findall(_URL_HOST.sub("://", value))
            if any(map(_SENSITIVE_SET.search, names)) or _URL_LOGIN.search(value) or has_token_format(value):
                skip = "sensitive_values"  # never repeat a secret on a second command line
        elif flag in ("values", "set-file") and "://" in value:
            remote = True
            credentials = credentials or bool(_URL_LOGIN.search(value))
    wanted = _VALUE_FLAGS | (_REMOTE_PASS if remote else frozenset())
    passed: list[str] = []
    for flag, value in flags:
        if flag in wanted:
            passed.append(f"--{flag}" if value is None else f"--{flag}={value}")
    upgrade = verb == "upgrade"
    given = any(n in _VALUE_FLAGS for n, _ in flags)
    # without values an upgrade keeps the previous ones, which only the release Secret knows
    reliable = not (_on(flags, "reuse-values") or _on(flags, "reset-then-reuse-values")
                    or (upgrade and not given and not _on(flags, "reset-values")))
    return Command(
        tool="helm",
        verb=verb,
        executable=executable,
        namespace=_last(flags, "namespace") or environ.get("HELM_NAMESPACE") or None,
        context=_last(flags, "kube-context") or environ.get("HELM_KUBECONTEXT") or None,
        kubeconfig=_last(flags, "kubeconfig"),
        server=_last(flags, "kube-apiserver") or environ.get("HELM_KUBEAPISERVER") or None,
        unverifiable_target=bool(_last(flags, "kube-tls-server-name") or environ.get("HELM_KUBETLS_SERVER_NAME")),
        remote=remote,
        credentials=credentials,
        identity_override=any(n in _HELM_IDENTITY for n, _ in flags) or bool(environ.get("HELM_KUBETOKEN")),
        release=release,
        chart=chart,
        rollback=_on(flags, "atomic") or _on(flags, "rollback-on-failure"),
        preflight_args=tuple(passed),
        preflight_skip=skip,
        templates_reliable=reliable,
        upgrade=upgrade,
    )


def _kubectl(executable: str, args: list[str]) -> Command:
    positionals, flags = _parse(args, _KUBE_VALUE, _KUBE_BOOL, _KUBE_OPTIONAL, _KUBE_SHORT, frozenset({"apply"}))
    if len(positionals) != 1:  # "apply view-last-applied" and friends change nothing
        raise Unsupported("unsupported_command")
    if _on(flags, "help") or _is_dry_run(flags):
        raise Unsupported("not_a_deployment")
    files = tuple(part for n, v in flags if n == "filename" and v is not None for part in v.split(",") if part)
    kustomize = _last(flags, "kustomize")
    if bool(files) == bool(kustomize):
        raise Unsupported("unsupported_arguments")
    return Command(
        tool="kubectl",
        verb="apply",
        executable=executable,
        namespace=_last(flags, "namespace"),
        context=_last(flags, "context"),
        kubeconfig=_last(flags, "kubeconfig"),
        server=_last(flags, "server"),
        cluster=_last(flags, "cluster"),
        unverifiable_target=_last(flags, "tls-server-name") is not None,
        identity_override=any(n in _KUBE_IDENTITY for n, _ in flags),
        files=files,
        kustomize=kustomize,
        recursive=_on(flags, "recursive"),
        selector=_last(flags, "selector"),
    )
