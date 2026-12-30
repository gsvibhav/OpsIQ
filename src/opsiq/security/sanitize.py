"""Pipeline: strip controls -> redact -> neutralise -> cap length. Fails closed."""

from __future__ import annotations

import re
from collections.abc import Callable

from .neutralize import neutralize
from .redact import Redactor, has_token_format
from .safetext import SafeText, _make
from .terminal import strip_controls

MAX_LINE_BYTES = 64 * 1024  # longer input lines are dropped whole, never split
MAX_LINE_CHARS = 4096  # output cap, applied AFTER redaction
MAX_TEXT_LINES = 200
_TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d) ")


class LineSanitizer:
    """Sanitise the lines of ONE stream, in order.

    Redaction depends on what came before: a value announced for the next line, a
    YAML block, a private key. So once anything may have gone unseen (an oversized
    line, a lost connection, a partial line), or redaction itself fails, every
    later line is withheld. Nothing about the text that follows can show what was
    missed, so there is no recovery.
    """

    def __init__(self) -> None:
        self._redactor = Redactor()
        self.failed = False
        self.lost = False
        self.dropped = 0
        self.quarantined = 0

    def lose_context(self) -> None:
        self.lost = True

    def line(self, raw: str) -> SafeText | None:
        if self.failed or len(raw) > MAX_LINE_BYTES:
            self.dropped += 1
            self.lose_context()
            return None
        if self.lost:
            self.quarantined += 1
            return None
        try:
            stamp = _TIMESTAMP.match(raw)
            prefix = stamp[0] if stamp else ""  # added by the kubelet, not by the application
            body = neutralize(self._redactor.line(strip_controls(raw[len(prefix) :])))
            if len(body) > MAX_LINE_CHARS:
                body = body[:MAX_LINE_CHARS] + " [truncated]"
            return _make(prefix + body)
        except Exception:  # noqa: BLE001 - never let unredacted text or its error escape
            self.failed = True
            self.dropped += 1
            return None


class StreamSanitizer:
    """Accept arbitrary byte chunks and only ever process complete lines."""

    def __init__(self, accept: Callable[[str], bool] | None = None) -> None:
        """``accept`` sees each raw line first; a refused line is not redacted or returned."""
        self._accept = accept
        self._lines = LineSanitizer()
        self._buffer = bytearray()
        self._skipping = False
        self.oversized = 0

    def __repr__(self) -> str:  # the buffer holds raw text and must never be printed
        return f"StreamSanitizer(dropped={self._lines.dropped}, oversized={self.oversized})"

    @property
    def failed(self) -> bool:
        return self._lines.failed

    @property
    def quarantined(self) -> int:
        return self._lines.quarantined

    def lose_context(self) -> None:
        """Text belonging here was not, or may not have been, seen."""
        self._lines.lose_context()

    @property
    def lost(self) -> bool:
        return self._lines.lost

    @property
    def dropped(self) -> int:
        return self._lines.dropped + self.oversized

    def feed(self, chunk: bytes) -> list[SafeText]:
        out: list[SafeText] = []
        start = 0
        while True:
            end = chunk.find(b"\n", start)
            piece = chunk[start:] if end < 0 else chunk[start:end]
            if not self._skipping:
                if len(self._buffer) + len(piece) > MAX_LINE_BYTES:
                    self._buffer.clear()
                    self._skipping = True
                    self.oversized += 1
                    self.lose_context()
                else:
                    self._buffer += piece
            if end < 0:
                return out
            if self._skipping:
                self._skipping = False
            else:
                self._emit(out)
            start = end + 1

    def finish(self, *, interrupted: bool = False) -> list[SafeText]:
        """End of stream. A partial line from a broken connection is discarded.

        A caller that reads the same stream again (``accept`` given) decides for
        itself whether anything was lost; otherwise a discarded part counts as lost.
        """
        out: list[SafeText] = []
        if interrupted and self._buffer and not self._accept:
            self.lose_context()
        if interrupted or self._skipping:
            self._buffer.clear()
            self._skipping = False
        elif self._buffer:
            self._emit(out)
        return out

    def _emit(self, out: list[SafeText]) -> None:
        text = self._buffer.decode("utf-8", errors="replace").removesuffix("\r")
        self._buffer.clear()
        if self._accept and not self._accept(text):
            return
        safe = self._lines.line(text)
        if safe is not None:
            out.append(safe)


def sanitize_text(text: str) -> SafeText | None:
    """Sanitise a complete short text (event message, command line). None if it failed."""
    try:
        lines = LineSanitizer()
        parts = text[: MAX_LINE_BYTES].split("\n")
        if len(text) > MAX_LINE_BYTES and len(parts) > 0:
            parts.pop()  # a cut line could hold half a secret
        out = [safe for part in parts[:MAX_TEXT_LINES] if (safe := lines.line(part.removesuffix("\r"))) is not None]
        if lines.failed or (not out and text):
            return None
        return _make("\n".join(str(s) for s in out))
    except Exception:  # noqa: BLE001
        return None


def describe_exception(exc: BaseException) -> SafeText:
    """Type and HTTP status only. Messages can carry headers, bodies or credentials."""
    name = re.sub(r"[^A-Za-z0-9_]", "", type(exc).__name__)[:64] or "Error"
    status = getattr(exc, "status", None)
    return _make(f"{name} status={status}" if isinstance(status, int) else name)


__all__ = ["LineSanitizer", "StreamSanitizer", "sanitize_text", "describe_exception", "has_token_format"]
