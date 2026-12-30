"""Load YAML that someone else wrote, within limits.

A few hundred bytes of aliases can stand for gigabytes once followed, and a
reference to an enclosing node makes a structure with no end. The parser's events
are walked first, without building anything, and the document is refused if what
it stands for is too large, too deep or circular. Errors never quote content.
"""

from __future__ import annotations

from typing import Any

import yaml

MAX_DEPTH = 100
MAX_NODES = 2_000_000  # after following aliases
MAX_ALIASES = 100
MAX_ALIAS_NODES = 10_000  # what aliases may add in all
MAX_ALIAS_CHARS = 256 * 1024

_Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


class UnsafeYaml(ValueError):
    def __init__(self) -> None:
        super().__init__("yaml_too_complex")


def check(text: str | bytes) -> None:
    """Raise ``UnsafeYaml`` if over a limit, ``yaml.YAMLError`` if it is not YAML."""
    stack: list[list[Any]] = []  # open collections: [anchor, nodes, characters, height]
    sizes: dict[str, tuple[int, int, int]] = {}  # anchor -> expanded nodes, characters and height
    total = aliases = added_nodes = added_chars = 0

    def place(nodes: int, chars: int, height: int) -> None:
        if stack:
            stack[-1][1] += nodes
            stack[-1][2] += chars
            stack[-1][3] = max(stack[-1][3], height + 1)

    for event in yaml.parse(text, Loader=_Loader):
        if isinstance(event, (yaml.SequenceStartEvent, yaml.MappingStartEvent)):
            if len(stack) >= MAX_DEPTH:
                raise UnsafeYaml
            if event.anchor:
                sizes.pop(event.anchor, None)
            stack.append([event.anchor, 1, 0, 1])
            total += 1
        elif isinstance(event, (yaml.SequenceEndEvent, yaml.MappingEndEvent)):
            anchor, nodes, chars, height = stack.pop()
            if anchor:
                sizes[anchor] = (nodes, chars, height)
            place(nodes, chars, height)
        elif isinstance(event, yaml.ScalarEvent):
            if event.anchor:
                sizes[event.anchor] = (1, len(event.value), 0)
            place(1, len(event.value), 0)
            total += 1
        elif isinstance(event, yaml.AliasEvent):
            aliases += 1
            circular = any(frame[0] == event.anchor for frame in stack)
            if aliases > MAX_ALIASES or circular or event.anchor not in sizes:
                raise UnsafeYaml
            nodes, chars, height = sizes[event.anchor]
            if len(stack) + height > MAX_DEPTH:  # as deep as writing it out here would be
                raise UnsafeYaml
            added_nodes += nodes
            added_chars += chars
            total += nodes
            place(nodes, chars, height)
            if added_nodes > MAX_ALIAS_NODES or added_chars > MAX_ALIAS_CHARS:
                raise UnsafeYaml
        elif isinstance(event, yaml.DocumentStartEvent):
            sizes = {}
        if total > MAX_NODES:
            raise UnsafeYaml


def load(text: str | bytes) -> Any:
    check(text)
    return yaml.load(text, Loader=_Loader)  # noqa: S506 - safe loader, after the limits


def load_all(text: str | bytes) -> list[Any]:
    check(text)
    return list(yaml.load_all(text, Loader=_Loader))  # noqa: S506 - safe loader, after the limits
