"""SR-001 and SR-005: once text may have gone unseen, nothing that follows is kept.

Real observer, scripted API server. Every check covers the evidence files,
report.md, report.json and the terminal lines.
"""

import pytest

from opsiq.k8s import logs as logs_module
from opsiq.observer import kube
from opsiq.security import LineSanitizer, StreamSanitizer

from .fake_api import pod, stamp
from .test_replay import lines, run


@pytest.fixture(autouse=True)
def short_settle(monkeypatch):
    monkeypatch.setattr(kube, "SETTLE", 0.3)


SECRET = "CANARY-sr-secret"  # deliberately unlabelled: no pattern can recognise it
KEY = ["MIIsynthetic0NotAKey1" + "Ab3" * 14, "Cd4Ef5Gh6" * 7, "CANARYkeyTail01"]  # shaped like a key, and not one
AFTER = ["INFO one", "INFO two", "INFO three", "INFO four", SECRET, *KEY]  # ordinary lines prove nothing


def outputs(summary, found):
    reports = [(found.path / name).read_text() for name in ("report.md", "report.json")]
    return [found.everything().decode("utf-8", "replace"), *reports, "\n".join(summary.report), repr(summary)]


def observe(tmp_path, connections, *, during=3.0, restarts=0, previous=None, include_logs=True):
    def setup(api):
        api.objects["pods"] = [pod("a", restarts=restarts, last={"terminated": {
            "exitCode": 1, "reason": "Error", "finishedAt": "2030-01-01T00:00:00Z"}} if restarts else None)]
        api.logs[("a", "app")] = connections
        if previous:
            api.logs[("a", "app", "previous")] = [(previous, "eof")]

    api, summary, found = run(tmp_path, setup, during=during, include_logs=include_logs, show_excerpts=True)
    for text in outputs(summary, found):
        assert "CANARY" not in text
    return api, summary, found


def stored(found):
    return [line.split(" ", 1)[1] for name, texts in found.logs.items() for line in texts]


@pytest.mark.parametrize("split", [False, True])
def test_nothing_after_an_oversized_line(tmp_path, split):
    huge = f"{stamp(2)} " + "x" * 70_000 + " password:\n"
    body = [*lines("INFO before"), huge, *lines(*AFTER, start=3)]
    if split:  # the oversized line arrives in pieces
        body = [body[0], huge[:100], huge[100:65_000], huge[65_000:], *body[2:]]
    _, summary, found = observe(tmp_path, [(body, "hang")])
    assert stored(found) == ["INFO before"]
    assert found.gaps("OversizedLines") and found.gaps("ContextLost")[0]["count"] == len(AFTER)
    assert "log_gaps" in summary.notes


@pytest.mark.parametrize("older_first", [False, True])
def test_nothing_after_a_reconnect_that_cannot_be_joined_up(tmp_path, older_first):
    if older_first:  # unknown older lines ahead of the known one
        second = [f"2000-01-01T00:00:00.1Z {SECRET}\n", *lines("INFO one", *AFTER)]
    else:  # the file was rotated: a short log that looks complete
        second = lines(*AFTER, start=500)
    _, _, found = observe(tmp_path, [(lines("INFO one"), "drop"), (second, "hang")])
    assert stored(found) == ["INFO one"]
    assert found.gaps("NoOverlapAfterReconnect") and found.gaps("ContextLost")


def test_a_reconnect_must_meet_the_last_line_not_just_an_earlier_one(tmp_path):
    first = lines("INFO one", "INFO two")
    second = [first[0], *lines(SECRET, start=500)]
    _, _, found = observe(tmp_path, [(first, "drop"), (second, "hang")])
    assert stored(found) == ["INFO one", "INFO two"] and found.gaps("ContextLost")


def test_a_partial_line_that_is_never_delivered_again(tmp_path):
    first = lines("INFO one") + [f"{stamp(2)} password:"]  # no newline: discarded
    _, _, found = observe(tmp_path, [(first, "drop"), (lines(*AFTER, start=500), "hang")])
    assert stored(found) == ["INFO one"]


def test_only_a_partial_line_had_arrived(tmp_path):
    _, _, found = observe(tmp_path, [([f"{stamp(1)} password:"], "drop"), (lines(*AFTER, start=500), "hang")])
    assert stored(found) == [] and found.gaps("ContextLost")


def test_a_reconnect_that_meets_the_last_line_loses_nothing(tmp_path):
    first = lines("INFO one", "INFO two")
    again = [*first, *lines("INFO three", start=3)]
    _, _, found = observe(tmp_path, [(first, "drop"), (again, "hang")])
    assert stored(found) == ["INFO one", "INFO two", "INFO three"] and not found.gaps("ContextLost")


def test_a_previous_instance_is_read_from_its_first_line(tmp_path):
    previous = lines("password:", SECRET, "FATAL dying")
    api, _, found = observe(tmp_path, [(lines("INFO new instance"), "hang")], restarts=1, previous=previous)
    assert any("FATAL dying" in line for line in found.logs[("a", "app", 0, True)])
    [params] = [p for r, p, _ in api.requests if r == "log" and p.get("previous") == "True"]
    assert "tailLines" not in params and "sinceSeconds" not in params


def test_a_previous_instance_read_cut_by_the_byte_limit(tmp_path, monkeypatch):
    previous = lines("INFO one", "INFO two") + [f"{stamp(9)} password={SECRET}"]
    monkeypatch.setattr(logs_module, "BACKLOG_BYTES", len("".join(previous)) - 4)
    _, _, found = observe(tmp_path, [(lines("INFO new instance"), "hang")], restarts=1, previous=previous)
    assert found.gaps("PreviousTruncated")


PROBE = [([], "hang"), ([], "hang")]  # the followed stream delivers nothing, also when reopened


def probe(tmp_path, body, monkeypatch, **options):
    monkeypatch.setattr(logs_module, "SILENT_SECONDS", 0.3)

    def setup(api):
        api.objects["pods"] = [pod("a")]
        api.logs[("a", "app")] = list(PROBE)
        api.logs[("a", "app", "read")] = [(body, "eof")]

    api, summary, found = run(tmp_path, setup, during=1.5, show_excerpts=True, **options)
    for text in outputs(summary, found):
        assert "CANARY" not in text
    return api, summary, found


def test_the_end_of_run_probe_is_read_from_the_first_line_and_is_as_strict(tmp_path, monkeypatch):
    huge = f"{stamp(2)} " + "x" * 70_000 + "\n"
    api, _, found = probe(tmp_path, [*lines("password:", SECRET), huge, *lines(*AFTER, start=3)], monkeypatch)
    [params] = [p for r, p, _ in api.requests if r == "log" and "follow" not in p]
    assert "tailLines" not in params and "sinceSeconds" not in params and params["limitBytes"]
    assert stored(found) == ["password:", "[REDACTED]"]
    assert found.gaps("StreamDeliveredNothing") and found.gaps("ContextLost")


def test_the_probe_of_a_quiet_container_records_nothing(tmp_path, monkeypatch):
    _, _, found = probe(tmp_path, [], monkeypatch)
    assert not found.gaps("StreamDeliveredNothing") and stored(found) == []


def test_disabled_logs_are_never_requested(tmp_path):
    api, summary, found = observe(tmp_path, [(lines(*AFTER), "hang")], include_logs=False, restarts=1,
                                  previous=lines(SECRET))
    assert api.count("log") == 0 and found.logs == {}
    assert found.gaps("LogsDisabled") and "logs_not_collected" in summary.notes
    assert "log_gaps" not in summary.notes and found.manifest["log_completeness"] == "not_collected"
    assert "--no-logs" in (found.path / "report.md").read_text()
    assert found.of("StateTransition")  # status is still collected


def released(body):
    sanitizer = LineSanitizer()
    sanitizer.lose_context()
    return [str(s) for line in body if (s := sanitizer.line(line)) is not None]


def test_there_is_no_recovery():
    assert released(["a", "b", "c", "d", "", "e"] * 100) == []


def test_a_discarded_partial_line_counts_as_lost_without_a_replay():
    stream = StreamSanitizer()
    stream.feed(b"password:")
    stream.finish(interrupted=True)
    assert stream.lost and stream.feed(b"CANARY\n") == [] and stream.quarantined == 1
