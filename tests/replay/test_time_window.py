"""SR-006: what is known to belong to the observation, what is only stamped so, and what is left out."""

import pytest

from opsiq.k8s import logs as logs_module
from opsiq.observer import kube

from .fake_api import pod, stamp
from .test_replay import lines, run


@pytest.fixture(autouse=True)
def short_settle(monkeypatch):
    monkeypatch.setattr(kube, "SETTLE", 0.3)


def old(*texts):
    return [f"2020-01-01T00:00:00.{i:09d}Z {text}\n" for i, text in enumerate(texts, 1)]


def listed(tmp_path, body, *, restarts=0, previous=None, born=False, **options):
    """A pod that was there when observation began, unless ``born``."""
    def setup(api):
        last = {"terminated": {"exitCode": 1, "reason": "Error"}} if restarts else None
        item = pod("a", restarts=restarts, last=last)
        if born:
            api.watch_scripts["pods"] = [[{"type": "ADDED", "object": item}]]
        else:
            api.objects["pods"] = [item]
        api.logs[("a", "app")] = [(body, "hang")]
        if previous:
            api.logs[("a", "app", "previous")] = [(previous, "eof")]

    _, summary, found = run(tmp_path, setup, during=2.5, **options)
    return summary, found


def records(found, previous=False):
    import json

    return [json.loads(line) for path in sorted((found.path / "logs").glob("*.jsonl"))
            for line in path.read_text().splitlines() if json.loads(line)["previous"] == previous]


def texts(found, previous=False):
    return [r["text"].split(" ", 1)[-1] for r in records(found, previous)]


def count(found, reason):
    return sum(g["count"] for g in found.gaps(reason))


def test_every_line_is_judged_by_itself(tmp_path):
    body = [*old("before"), *lines("first new"), *old("late arrival"), "unstamped\n", *lines("second new", start=2)]
    summary, found = listed(tmp_path, body)
    assert texts(found) == ["first new", "second new"]
    assert count(found, "OutsideTimeWindow") == 2 and count(found, "MissingTimestamp") == 1
    assert count(found, "TimeBoundaryUnverified") == 2 and not any(r["time_verified"] for r in records(found))
    assert "log_time_unverified" in summary.notes


def test_no_margin_admits_lines_from_just_before(tmp_path):
    from datetime import datetime, timedelta, timezone

    just_before = (datetime.now(timezone.utc) - timedelta(seconds=3)).strftime("%Y-%m-%dT%H:%M:%S.1Z")
    _, found = listed(tmp_path, [f"{just_before} before\n", *lines("new")])
    assert texts(found) == ["new"]


def test_the_boundary_never_reaches_back_before_the_start():
    # "Date" was cut to whole seconds: 12:00:05 can mean anything up to 12:00:06
    assert logs_module._cutoff("Wed, 30 Dec 2026 12:00:05 GMT", 2.25) == "2026-12-30T12:00:03.750000000"


def test_a_node_clock_far_behind_loses_lines_but_not_silently(tmp_path):
    summary, found = listed(tmp_path, old("new but stamped in the past", "another"))
    assert texts(found) == [] and count(found, "OutsideTimeWindow") == 2
    assert "log_time_unverified" in summary.notes
    report = (found.path / "report.md").read_text()
    assert "OutsideTimeWindow (2)" in report


def test_a_previous_instance_that_may_predate_the_run_is_filtered(tmp_path):
    _, found = listed(tmp_path, lines("now"), restarts=1, previous=[*old("long ago"), *lines("FATAL recent")])
    assert texts(found, previous=True) == ["FATAL recent"] and count(found, "OutsideTimeWindow") == 1
    assert not records(found, previous=True)[0]["time_verified"]


def test_a_pod_created_during_the_run_keeps_everything_whatever_its_clock_says(tmp_path):
    summary, found = listed(tmp_path, [*old("skewed node"), "unstamped\n"], born=True)
    assert texts(found) == ["skewed node", "unstamped"]
    assert [r["time_verified"] for r in records(found)] == [True, True]
    assert not found.gaps("OutsideTimeWindow") and count(found, "MissingTimestamp") == 1


def test_an_instance_started_by_a_restart_during_the_run_is_verified(monkeypatch):
    from opsiq.evidence import ContainerRef, ResourceRef
    from opsiq.k8s.logs import LogCollector

    collector = LogCollector(None, None, lambda: "")
    monkeypatch.setattr(collector, "_schedule", lambda: None)
    monkeypatch.setattr(collector, "_restarted", lambda *args: None)
    ref = ResourceRef("Pod", "ns", "a", "uid-a")
    for restarts in (2, 3):
        collector.container(ContainerRef(ref, "app", restarts, preexisting=True), has_log=True, running=True,
                            failing=False, preexisting=True)
    assert [s.verified for s in collector.streams.values()] == [False, True]
    assert [collector._began_during("uid-a", "app", i) for i in (1, 2, 3)] == [False, False, True]


def test_older_text_beyond_the_limit_ends_the_read(tmp_path, monkeypatch):
    monkeypatch.setattr(logs_module, "BACKLOG_BYTES", 200)
    summary, found = listed(tmp_path, [*old(*["filler"] * 20), stamp(1) + " after\n"])
    assert texts(found) == [] and found.gaps("BacklogLimit") and "log_gaps" in summary.notes
