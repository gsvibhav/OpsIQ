"""SR-003: time grows with the length of the input, not its square.

Threshold per line: 30 ms plus 3 microseconds per character, best of three runs.
Measured on the development machine the worst shape needs about 0.3 microseconds
per character; the expressions replaced here needed over 1.3 s for 44,000 characters.
"""

import re
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from opsiq.analyze import findings
from opsiq.security import LineSanitizer
from opsiq.security.redact import MARK, _jwt_spans, _mask_url_passwords

SIZES = (8_000, 16_000, 32_000, 64_000)
SHAPES = ["http://a:b", "a://b:", "http://password", "://Error", "eyJ-", "eyJaaaa.", "eyJ.", "-eyJaaaa", "a@",
          "://@", "password is ", "password=", "secret: ", "-----BEGIN ", "MII", "Exception", "a", "password",
          "cookie: a ", "a;password=b", "x;=", "{[", "\\\"", "?sig=", "token is '", "bearer ", "1.", "A1a"]


def best(function, line):
    times = []
    for _ in range(3):
        began = time.perf_counter()
        function(line)
        times.append(time.perf_counter() - began)
        if times[-1] < 0.03:
            break
    return min(times)


def budget(size):
    return 0.03 + size * 3e-6


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("size", SIZES)
def test_redaction_is_linear(shape, size):
    line = (shape * size)[:size]
    assert best(lambda text: LineSanitizer().line(text), line) < budget(size)


@pytest.mark.parametrize("prefix", ["password is", "password=", "secret:", "cookie:", "password: |", "-----BEGIN "])
@pytest.mark.parametrize("size", SIZES)
def test_long_blank_runs_are_linear(prefix, size):
    assert best(lambda text: LineSanitizer().line(text), prefix + " " * size + "x") < budget(size)


@pytest.mark.parametrize("shape", ["a", "Error", "secret", "a Exceptio"])
def test_report_error_matcher_is_linear(shape):
    for size in (1_000, 4_000):  # stored lines are capped near 4,000 characters
        assert best(findings._ERROR.search, (shape * size)[:size]) < 0.01 + size * 1e-6


# the expressions that were replaced, kept as the reference for what must still be found
OLD_URL = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,20}://)[^\s\"'/@:]*:(?!\d{1,5}(?:[/?#\s\"']|$))[^\s\"']*@")
OLD_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
PIECES = st.lists(st.sampled_from(["http://", "a", "://", ":", "@", "/", " ", "'", "8080", "?", "eyJ", "abcd", ".",
                                   "-", "_", "x", "é"]), max_size=24).map("".join)


@settings(max_examples=3000, deadline=None)
@given(PIECES)
def test_new_parsers_find_exactly_what_the_old_expressions_did(text):
    assert _mask_url_passwords(text) == OLD_URL.sub(r"\1" + MARK + "@", text)
    assert _jwt_spans(text) == [match.span() for match in OLD_JWT.finditer(text)]
