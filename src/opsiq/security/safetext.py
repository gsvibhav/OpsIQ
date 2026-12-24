"""A string that has been through sanitisation.

Python cannot make this unforgeable. It stops accidents: a plain ``str`` is never
accepted where a ``SafeText`` is required, and only the sanitiser holds the key.
"""

from __future__ import annotations

from typing import Any, NoReturn

_KEY = object()


class SafeText:
    __slots__ = ("_value",)
    _value: str

    def __init__(self, value: str, key: object = None) -> None:
        if key is not _KEY:
            raise TypeError("SafeText can only be created by opsiq.security")
        object.__setattr__(self, "_value", value)

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("SafeText is immutable")

    def __str__(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return f"SafeText({self._value!r})"

    def __len__(self) -> int:
        return len(self._value)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SafeText) and other._value == self._value

    def __hash__(self) -> int:
        return hash((SafeText, self._value))


def _make(value: str) -> SafeText:
    return SafeText(value, _KEY)
