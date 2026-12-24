"""Static guarantees about the source tree."""

import ast
from pathlib import Path

SRC = Path(__file__).parents[2] / "src" / "opsiq"
NETWORK = {"socket", "ssl", "http", "urllib", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "kubernetes_asyncio"}


def modules():
    for path in SRC.rglob("*.py"):
        yield path, ast.parse(path.read_text())


def test_no_network_code_and_subprocess_only_where_expected():
    for path, tree in modules():
        allowed = {"subprocess"} if path.parent.name == "runner" else set()
        if path.parts[-2:] == ("adapters", "preflight.py"):
            allowed = {"subprocess"}  # the read-only rendering command
        if path.parent.name == "k8s":
            allowed = {"aiohttp", "kubernetes_asyncio"}  # only the API client talks to the network
        forbidden = (NETWORK | {"subprocess"}) - allowed
        for node in ast.walk(tree):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module or ""]
            # parsing a URL is not network access
            assert not {n.split(".")[0] for n in names if n != "urllib.parse"} & forbidden, path


def test_only_the_security_package_constructs_safe_text():
    for path, tree in modules():
        if path.parent.name == "security":
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                assert not {a.name for a in node.names} & {"_make", "_KEY"}, path
            if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "SafeText":
                raise AssertionError(f"SafeText constructed in {path}")


def test_nothing_is_run_through_a_shell():
    for path, tree in modules():
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "shell":
                raise AssertionError(f"shell= used in {path}")
