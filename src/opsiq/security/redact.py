"""Best-effort secret redaction for one stream of lines.

This finds known shapes and sensitive field names. It cannot find every secret.
All patterns must stay linear-time: the input is untrusted.
"""

from __future__ import annotations

import re

MARK = "[REDACTED]"

# --- known token formats -------------------------------------------------------------
_JWT_RUN = re.compile(r"[A-Za-z0-9_.-]+")
_JWT_HEAD = re.compile(r"\beyJ")
_TOKEN_FORMATS = re.compile(
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"  # AWS key id
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}"
    r"|\bglpat-[A-Za-z0-9_-]{16,}"
    r"|\bxox[abposr]-[A-Za-z0-9-]{10,}"
    r"|\bsk-[A-Za-z0-9_-]{16,}"  # OpenAI, Anthropic
    r"|\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}"
    r"|\bAIza[0-9A-Za-z_-]{30,}"
    r"|\bya29\.[0-9A-Za-z_-]{20,}"
    r"|\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"
    r"|\bnpm_[A-Za-z0-9]{30,}"
)
_DER = re.compile(r"\bMII[A-Za-z0-9+/]{13,}={0,2}")  # base64 DER: keys and certificates
_BASE64_LINE = re.compile(r"\s*[A-Za-z0-9+/]{60,}={0,2}\s*")

# --- headers and URLs ----------------------------------------------------------------
_HEADER = re.compile(
    r"(?i)(?<![A-Za-z])((?:proxy-)?authorization|x-api-key|api-key|set-cookie|cookie)(\\?[\"']?\s*[:=]\s*\\?[\"']?)"
)
_SCHEME = re.compile(r"(?i)\b(bearer|basic|sharedaccesssignature)(\s+)([A-Za-z0-9+/=._~-]{8,})")
# "scheme://user:" not followed by a port; the password then runs to the last "@" of the word
_URL_USERPASS = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,20}://)[^\s\"'/@:]*:(?!\d{1,5}(?:[/?#\s\"']|$))")
_WORD = re.compile(r"[^\s\"']+")
_URL_USER = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,20}://)[^\s\"'/@]+@")
_QUERY = re.compile(
    r"(?i)([?&;](?:sig|signature|code|key|access_token|x-amz-signature|x-amz-credential|x-amz-security-token"
    r"|x-goog-signature)=)[^&\s\"';]+"
)

# a quoted value announced in prose, and a sensitive query pair that was URL-encoded
_PROSE = re.compile(
    r"(?i)\b((?:password|passwd|passphrase|secret|token|api[_ -]?key)\s+(?:is|was)\s*(?::\s*)?)(\\?[\"'])"
    r"(?!(?:expired|invalid|missing|required|empty|null|wrong|incorrect)\b)[^\"'\\]{3,200}(?=\2)"
)
_ENCODED = re.compile(r"(?i)((?:password|passwd|pwd|secret|token|api_?key)%3D)(?:(?!%26)[^\s&;\"'])+")

# --- sensitive field names -----------------------------------------------------------
_IDENT = re.compile(r"[A-Za-z0-9_.-]+")
_SENSITIVE = re.compile(
    r"(?i)password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|account[_-]?key"
    r"|shared[_-]?access[_-]?key|private[_-]?key|credential|signature|session[_-]?id|connection[_-]?string|conn[_-]?str"
    r"|(?:^|[_.-])(?:pass|auth)$"
)
# names that mention a secret but hold something useful for diagnosis
_NOT_SENSITIVE = re.compile(
    r"(?i)(?:names?|file|path|url|uri|endpoint|type|expiry|expires|expiration|expires_in|length|len|count|limit|ttl"
    r"|timeout|enabled|required|policy|version|ref|error|exception|failure|failed|notfound|invalid|expired|denied"
    r"|missing|mismatch|tokeni[sz]er|\.(?:ya?ml|json|go|py|java|cs|js|ts|sh|conf|config|log))$"
    r"|(?:max|min|num|total|prompt|completion|input|output)[_-]?tokens"
)
_BENIGN_VALUES = frozenset(
    "expired invalid missing required null none nil empty undefined not is was true false unset unknown"
    " failed ok success enabled disabled yes no".split()
)
_SEPARATOR = re.compile(r"(?:\\?[\"'])?\s*(=>|:=|=|:)\s*")
# '&' ends a value only when another query parameter follows
_UNQUOTED = re.compile(r"(?:[^\s;&\"']|&(?![A-Za-z_][A-Za-z0-9_.-]{0,64}=))+")
_NEXT_WORD = re.compile(r"\s*[^\s;\"']+")
_LONE_VALUE = re.compile(r"\s*(?:\"[^\"]*\"|'[^']*'|\S+),?\s*")  # a value on its own line
_NON_SPACE = re.compile(r"\S")
_YAML_BLOCK = re.compile(r"[|>][-+]?\s*$")
_NEXT_PAIR = re.compile(r"[^;=]*;\s*[A-Za-z][A-Za-z ]*=")

# --- private key blocks --------------------------------------------------------------
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}")
_PEM_MAX_LINES = 200
# header and blank lines that are legitimately part of a key block
_PEM_HEADER = re.compile(r"(?:^|\s)(?:Proc-Type|DEK-Info|Version|Comment|Charset):|^\s*$")


def _looks_like_credential(value: str) -> bool:
    """Separates 'Bearer 9f8a...' from 'Bearer authentication failed'."""
    return len(value) >= 20 or any(c.isdigit() or c in "+/=" for c in value) or any(c.isupper() for c in value[1:])


def _mask_url_passwords(text: str) -> str:
    """One pass per word: a single expression for this backtracks quadratically."""
    if "@" not in text:
        return text

    def one(word: re.Match[str]) -> str:
        run = word[0]
        last = run.rfind("@")
        if last < 0:
            return run
        head = _URL_USERPASS.search(run)
        if head is None or head.end() > last:
            return run
        return run[: head.end(1)] + MARK + run[last:]

    return _WORD.sub(one, text)


def _jwt_spans(text: str) -> list[tuple[int, int]]:
    """``eyJ<4+>.<4+>.<any>``, found segment by segment so that each character is examined once."""
    if "eyJ" not in text:
        return []
    found = []
    for run in _JWT_RUN.finditer(text):
        parts = run[0].split(".")
        at, i = run.start(), 0
        while i + 2 < len(parts):
            head = _JWT_HEAD.search(text, at, at + len(parts[i]))
            if head and at + len(parts[i]) - head.end() >= 4 and len(parts[i + 1]) >= 4:
                end = at + len(parts[i]) + len(parts[i + 1]) + len(parts[i + 2]) + 2
                found.append((head.start(), end))
                at, i = end + 1, i + 3
            else:
                at, i = at + len(parts[i]) + 1, i + 1
    return found


def _mask_tokens(text: str) -> str:
    out, done = [], 0
    for start, end in _jwt_spans(text):
        out += [text[done:start], MARK]
        done = end
    out.append(text[done:])
    return _TOKEN_FORMATS.sub(MARK, "".join(out))


def _closing(text: str, start: int, quote: str) -> int:
    """Index of the closing quote, or end of line if it never closes."""
    i = start
    while i < len(text):
        if text.startswith(quote, i):
            return i
        i += 2 if text[i] == "\\" and len(quote) == 1 else 1
    return len(text)


def _bracket_end(text: str, start: int) -> int:
    depth = 0
    for i in range(start, len(text)):
        if text[i] in "{[":
            depth += 1
        elif text[i] in "}]":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(text)


class Redactor:
    """Stateful: remembers open key blocks and values that continue on later lines."""

    def __init__(self) -> None:
        self._pem_lines = 0  # >0 while inside a private key block
        self._pem_quiet = 0
        self._block_indent: int | None = None  # YAML block scalar under a sensitive key
        self._value_pending = False  # sensitive key whose value is on the next line

    def line(self, text: str) -> str:
        if self._pem_lines:
            return self._inside_pem(text)
        if self._block_indent is not None:
            indent = len(text) - len(text.lstrip())
            if not text.strip() or indent > self._block_indent:
                return " " * indent + MARK
            self._block_indent = None
        if self._value_pending and text.strip():
            self._value_pending = False
            if text.strip() not in ("{", "[") and _LONE_VALUE.fullmatch(text):
                return " " * (len(text) - len(text.lstrip())) + MARK
        begin = _PEM_BEGIN.search(text)
        if begin:
            end = _PEM_END.search(text, begin.end())
            if end:  # whole key on one line (escaped newlines)
                return self.line(text[: begin.start()] + MARK + text[end.end() :])
            self._pem_lines, self._pem_quiet = 1, 0
            return self._fields(text[: begin.start()]) + "[REDACTED PRIVATE KEY]"
        if _BASE64_LINE.fullmatch(text) and _mixed(text):
            return MARK
        return self._fields(text)

    def _inside_pem(self, text: str) -> str:
        end = _PEM_END.search(text)
        if end:
            self._pem_lines = 0
            return self.line(text[end.end() :]) if text[end.end() :].strip() else MARK
        self._pem_lines += 1
        if _BASE64_RUN.search(text):
            self._pem_quiet = 0
        elif not _PEM_HEADER.search(text):
            self._pem_quiet += 1
        if self._pem_quiet >= 3 or self._pem_lines > _PEM_MAX_LINES:
            self._pem_lines = 0  # not a real key block: resume with the next line
        return MARK

    def _headers(self, text: str) -> str:
        out: list[str] = []
        done = 0
        for header in _HEADER.finditer(text):
            start = header.end()
            if header.start() < done:
                continue
            quote = header.group(2)[-1]
            stop = _closing(text, start, quote) if quote in "\"'" else len(text)
            value = text[start:stop].strip()
            if value and value.lower() not in _BENIGN_VALUES and value != MARK:
                out += [text[done:start], MARK]
                done = stop
        out.append(text[done:])
        return "".join(out)

    def _fields(self, text: str) -> str:
        text = self._headers(text)
        text = _SCHEME.sub(
            lambda m: m[1] + m[2] + MARK if _looks_like_credential(m[3]) else m[0], text
        )
        text = _mask_url_passwords(text)
        text = _URL_USER.sub(r"\1" + MARK + "@", text)
        text = _QUERY.sub(r"\1" + MARK, text)
        text = _mask_tokens(text)
        text = _DER.sub(MARK, text)
        text = _PROSE.sub(r"\1\2" + MARK, text)
        text = _ENCODED.sub(r"\1" + MARK, text)
        return self._named_values(text)

    def _named_values(self, text: str) -> str:
        out: list[str] = []
        done = 0
        for match in _IDENT.finditer(text):
            key = match[0]
            if match.start() < done or not _SENSITIVE.search(key) or _NOT_SENSITIVE.search(key):
                continue
            span = self._value_span(text, match.start(), match.end(), key)
            if span is None:
                continue
            start, stop = span
            out.append(text[done:start])
            out.append(MARK)
            done = stop
        out.append(text[done:])
        return "".join(out)

    def _value_span(self, text: str, key_start: int, key_end: int, key: str) -> tuple[int, int] | None:
        before = text[key_start - 1] if key_start else ""
        if before == "<" and text.startswith(">", key_end):  # <Password>value</Password>
            stop = text.find("<", key_end + 1)
            stop = len(text) if stop < 0 else stop
            return (key_end + 1, stop) if stop > key_end + 1 else None
        sep = _SEPARATOR.match(text, key_end)
        if sep:
            start, operator = sep.end(), sep[1]
        elif key.startswith("--") and text[key_end : key_end + 1] == " ":  # --password value
            start, operator = key_end + 1, " "
            if text[start : start + 1] == "-":
                return None
        else:
            return None
        if not _NON_SPACE.search(text, start):
            self._value_pending = True
            return None
        if text.startswith(MARK, start):
            return None
        if _YAML_BLOCK.match(text, start):
            self._block_indent = len(text) - len(text.lstrip())
            return None
        for quote in ('\\"', '"', "'"):
            if text.startswith(quote, start):
                inner = start + len(quote)
                stop = _closing(text, inner, quote)
                return (inner, stop) if stop > inner and text[inner:stop] != MARK else None
        if text[start] in "{[":
            return start, _bracket_end(text, start)
        if "connection" in key.lower() or "connstr" in key.lower().replace("_", ""):
            return start, len(text)
        if operator == "=" and (before == ";" or _NEXT_PAIR.match(text, start)):  # key=va lue;Next=...
            stop = text.find(";", start)
            return (start, len(text) if stop < 0 else stop) if stop != start else None
        value = _UNQUOTED.match(text, start)
        if not value:
            return None
        word = value[0].rstrip(".,)").lower()
        if word in _BENIGN_VALUES or (before == "/" and word.isdigit()):
            return None
        stop = value.end()
        while text[stop - 1] in ":=":  # "secret: token: X" - the value was only a label
            following = _NEXT_WORD.match(text, stop)
            if not following:
                break
            stop = following.end()
        return start, stop


def _mixed(text: str) -> bool:
    return any(c.isdigit() for c in text) and any(c.islower() for c in text) and any(c.isupper() for c in text)


def has_token_format(text: str) -> bool:
    return bool(_TOKEN_FORMATS.search(text) or _DER.search(text) or _jwt_spans(text))


