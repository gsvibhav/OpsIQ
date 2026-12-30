import json
import time
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from opsiq.security import LineSanitizer, StreamSanitizer, describe_exception, sanitize_text
from tests.fixtures.redaction.corpus import BENIGN, BENIGN_SEQUENCES, KNOWN_MISSES, MULTI_LINE, SINGLE_LINE, C

PHASE0 = json.loads((Path(__file__).parents[1] / "fixtures/redaction/phase0_cases.json").read_text())
STAMP = "2026-12-23T08:40:14.940278295Z "


def clean(lines, prefix=""):
    sanitizer = LineSanitizer()
    return "\n".join(str(s) for line in lines if (s := sanitizer.line(prefix + line)) is not None)


@pytest.mark.parametrize("category,text,secret", SINGLE_LINE, ids=[f"{i}-{c[0]}" for i, c in enumerate(SINGLE_LINE)])
@pytest.mark.parametrize("prefix", ["", STAMP, "ERROR request failed "])
def test_single_line_secret_removed(category, text, secret, prefix):
    assert secret not in clean([text], prefix)


@pytest.mark.parametrize("category,lines,secret", MULTI_LINE, ids=[c[0] for c in MULTI_LINE])
@pytest.mark.parametrize("prefix", ["", STAMP])
def test_multi_line_secret_removed(category, lines, secret, prefix):
    assert secret not in clean(lines, prefix)


@pytest.mark.parametrize("case", PHASE0, ids=[c["name"] for c in PHASE0])
def test_phase0_cases(case):
    assert case["secret"] not in clean([case["text"]])


@pytest.mark.parametrize("text", BENIGN)
def test_benign_text_is_unchanged(text):
    assert clean([text]) == text


@pytest.mark.parametrize("lines", BENIGN_SEQUENCES)
def test_benign_sequences_are_unchanged(lines):
    assert clean(lines) == "\n".join(lines)


@pytest.mark.parametrize("text", KNOWN_MISSES)
def test_known_misses_are_documented(text):
    """If one of these starts passing, move it to the corpus and update docs/security.md."""
    assert C in clean([text])


def test_logs_resume_after_a_private_key_block():
    lines = [*MULTI_LINE[0][1], "ERROR after the key"]
    assert clean(lines).endswith("ERROR after the key")


def test_false_begin_marker_does_not_swallow_the_stream():
    lines = ["expected -----BEGIN PRIVATE KEY----- header", *[f"INFO step {i}" for i in range(6)]]
    assert "INFO step 5" in clean(lines)


@settings(max_examples=300, deadline=None)
@given(data=st.data(), newline=st.sampled_from([b"\n", b"\r\n"]))
def test_secrets_survive_no_chunk_split(data, newline):
    lines = [t for _, t, _ in data.draw(st.lists(st.sampled_from(SINGLE_LINE), min_size=1, max_size=5))]
    lines += data.draw(st.sampled_from(MULTI_LINE))[1]
    raw = newline.join(line.encode() for line in lines) + newline
    cuts = sorted(data.draw(st.lists(st.integers(0, len(raw)), max_size=12)))
    stream, out = StreamSanitizer(), []
    for a, b in zip([0, *cuts], [*cuts, len(raw)], strict=True):
        out += stream.feed(raw[a:b])
    out += stream.finish()
    joined = "\n".join(map(str, out))
    assert C not in joined and "two words" not in joined and "quoted spaces" not in joined


def test_interrupted_stream_discards_the_partial_line():
    stream = StreamSanitizer()
    assert stream.feed(b"ok\nsk-CANAR") == [sanitize_text("ok")]
    assert stream.finish(interrupted=True) == []


def test_oversized_line_is_dropped_whole_and_nothing_after_it_is_kept():
    stream = StreamSanitizer()
    huge = b"x" * 70_000 + b" password=" + C.encode()
    out = stream.feed(huge[:40_000]) + stream.feed(huge[40_000:] + b"\none\ntwo\nthree\nnext\n")
    assert out == [] and stream.oversized == 1 and stream.quarantined == 4


def test_redaction_failure_quarantines_the_stream(monkeypatch, capsys):
    stream = StreamSanitizer()

    def boom(self, text):
        raise RuntimeError(f"contains {text}")

    monkeypatch.setattr("opsiq.security.redact.Redactor.line", boom)
    assert stream.feed(f"password={C}\n".encode()) == []
    monkeypatch.undo()
    assert stream.feed(b"later\n") == [] and stream.failed and stream.dropped == 2
    assert sanitize_text("fine") is not None
    assert C not in "".join(capsys.readouterr()) and C not in repr(stream)


def test_exception_description_has_no_message():
    class ApiError(Exception):
        status = 403

    assert str(describe_exception(ApiError(f"Authorization: Bearer {C}"))) == "ApiError status=403"


def test_repr_does_not_expose_buffered_text():
    stream = StreamSanitizer()
    stream.feed(f"password={C}".encode())
    assert C not in repr(stream) and C not in str(stream)


@pytest.mark.parametrize(
    "marker",
    [
        "##vso[task.setvariable variable=a]b", "x ##[error]y", "##VSO[task.complete]",
        "#\x1b[0m#vso[x]", "#\u200b#[group]",
        "::add-mask::z", "  ::stop-commands::t", "::resume-token::", "log ::error file=a::m", "::set-output name=a::b",
        "\r::warning::w",
    ],
)
def test_ci_commands_are_broken(marker):
    for text in (marker, STAMP + marker):
        out = clean([text]).lower().removeprefix(STAMP.lower()).lstrip()
        assert "##vso[" not in out and "##[" not in out and not out.startswith("::")
        assert not any(f"::{c}" in out for c in ("add-mask", "error", "set-output", "warning", "stop-commands"))


def test_terminal_sequences_are_removed():
    hostile = "a\x1b[2Jb\x1b]8;;http://evil.invalid\x07c\x1b]8;;\x07d\x1b(Be\x9b31mf\u202eg\x7fh\tz"
    assert clean([hostile]) == "abcdefgh\tz"


@pytest.mark.parametrize(
    "line",
    ["a" * 60_000, "password" * 8_000, "password=" + '"' * 60_000, "://" * 20_000, "a://" + "a" * 60_000,
     "-----BEGIN " * 5_000, "token " * 10_000, "::" * 30_000, "\x1b[" * 30_000, "a." * 30_000, "bearer " * 8_000,
     "{[" * 30_000, "x;=" * 20_000, "password=a " * 5_900, "password: none " * 4_300, "pwd: x " * 9_000,
     "cookie: a " * 6_000, "a;password=b" * 5_400, "secret: a: " * 5_900],
)
def test_adversarial_lines_finish_quickly(line):
    started = time.perf_counter()
    LineSanitizer().line(line)
    assert time.perf_counter() - started < 1.0
