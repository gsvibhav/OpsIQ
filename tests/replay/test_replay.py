"""Observer behaviour against a scripted API server. Not a substitute for the e2e tests."""

import asyncio
import functools

import pytest

from opsiq.k8s import logs as logs_module
from opsiq.k8s import watch as watch_module
from opsiq.observer import kube
from opsiq.observer.protocol import ObservationSpec

from ..e2e.cluster import Evidence
from .fake_api import FakeApi, pod, stamp


@pytest.fixture(autouse=True)
def short_settle(monkeypatch):
    monkeypatch.setattr(kube, "SETTLE", 0.3)


def run(tmp_path, setup, *, during=1.0, facts_only=False, user=None, budget=10.0, code=1, include_logs=True,
        show_excerpts=False):
    async def main():
        async with FakeApi() as api:
            setup(api)
            observation = kube.create()
            spec = ObservationSpec(("x",), facts_only, 5.0, ("ns",), "app=x", api.kubeconfig(tmp_path, user), None,
                                   str(tmp_path / "out"),
                                   include_logs=include_logs, show_excerpts=show_excerpts)
            await observation.start(spec)
            await asyncio.sleep(during)
            await observation.command_finished(code)
            summary = await observation.finish(budget)
            await asyncio.sleep(0.1)
            leftover = [t for t in asyncio.all_tasks()
                        if t is not asyncio.current_task() and "opsiq" in str(t.get_coro().cr_code.co_filename)]
            return api, summary, Evidence(tmp_path / "out"), leftover

    api, summary, evidence, leftover = asyncio.run(main())
    assert not leftover, leftover
    for canary in (b"CANARY-ENV-VALUE", b"CANARY-ERROR-BODY", b"synthetic-token"):
        assert canary not in evidence.everything()
    return api, summary, evidence


def lines(*texts, start=1):
    """Lines written during the run: stamped a little ahead, so that they follow its start."""
    return [f"{stamp(start + i, ahead=30)} {text}\n" for i, text in enumerate(texts)]


def test_single_401_reloads_credentials_and_recovers(tmp_path):
    def setup(api):
        api.objects["pods"] = [pod("a")]
        api.failures["pods"] = [(401, {})]
        api.logs[("a", "app")] = [(lines("INFO hello"), "hang")]

    _, summary, found = run(tmp_path, setup)
    assert "INFO hello" in found.text()
    assert found.gaps("CredentialsReloaded")[0]["count"] == 1 and "auth_failed" not in summary.notes


def test_persistent_401_is_bounded_and_reported(tmp_path):
    def setup(api):
        for resource in ("pods", "events", "deployments", "replicasets", "statefulsets", "daemonsets", "jobs"):
            api.failures[resource] = [(401, {})] * 1000

    api, summary, found = run(tmp_path, setup, during=3.0)
    assert "auth_failed" in summary.notes and len(api.requests) < 100


def test_403_is_not_retried(tmp_path):
    def setup(api):
        api.objects["pods"] = [pod("a")]
        api.failures["jobs"] = [(403, {})] * 100
        api.failures["log"] = [(403, {})] * 100

    api, summary, found = run(tmp_path, setup, during=2.5)
    assert api.count("jobs") == 1 and api.count("log") == 1
    assert "forbidden" in summary.notes
    assert {g["source"] for g in found.gaps("Forbidden")} == {"watch", "logs"}


def test_a_brief_403_after_access_worked_is_retried(tmp_path):
    """A restarting API server refuses everything until its permission rules are loaded."""
    def setup(api):
        api.objects["pods"] = [pod("a")]
        api.failures["pods"] = [None, (403, {}), (403, {})]  # the list works, then the watch is refused twice
        api.failures["log"] = [None, (403, {})]
        api.logs[("a", "app")] = [(lines("INFO one"), "drop"), (lines("INFO one", "INFO two"), "hang")]

    _, summary, found = run(tmp_path, setup, during=6.0)
    assert "INFO two" in found.text()
    assert not found.gaps("Forbidden") and "forbidden" not in summary.notes
    assert {g["source"] for g in found.gaps("ConnectionLost") if g["ended"]} == {"watch", "logs"}


def test_a_brief_404_for_a_log_that_was_being_read_is_retried(tmp_path):
    """A restarting kubelet does not yet know its pods."""
    def setup(api):
        api.objects["pods"] = [pod("a")]
        api.failures["log"] = [None, (404, {}), (404, {})]
        api.logs[("a", "app")] = [(lines("INFO one"), "drop"), (lines("INFO one", "INFO two"), "hang")]

    _, _, found = run(tmp_path, setup, during=9.5)  # the three delays add up to about 7 s
    assert "INFO two" in found.text() and not found.gaps("NotFound")


def test_permission_withdrawn_during_a_run_is_bounded_and_reported(tmp_path, monkeypatch):
    monkeypatch.setattr(watch_module, "FORBIDDEN_RETRIES", 1)
    monkeypatch.setattr(logs_module, "FORBIDDEN_RETRIES", 1)

    def setup(api):
        api.objects["pods"] = [pod("a")]
        api.failures["pods"] = [None] + [(403, {})] * 100
        api.failures["log"] = [None] + [(403, {})] * 100
        api.logs[("a", "app")] = [(lines("INFO one"), "drop")]

    api, summary, found = run(tmp_path, setup, during=6.0)
    assert api.count("log") == 3 and api.count("pods") <= 4
    assert {g["source"] for g in found.gaps("Forbidden")} == {"watch", "logs"}
    assert "forbidden" in summary.notes


def test_429_honours_retry_after(tmp_path):
    def setup(api):
        api.objects["pods"] = [pod("a")]
        api.failures["pods"] = [(429, {"Retry-After": "2"})]

    api, _, found = run(tmp_path, setup, during=3.0)
    times = [t for r, p, t in api.requests if r == "pods" and "watch" not in p]
    assert times[1] - times[0] >= 1.9
    assert found.gaps("Throttled")[0]["ended"] and found.of("WorkloadStatus")


@pytest.mark.parametrize("how", ["status", "event"])
def test_410_relists_and_finds_deletions_missed_meanwhile(tmp_path, how):
    def setup(api):
        api.objects["pods"] = [pod("a"), pod("b")]
        if how == "status":
            api.failures["pods"] = [None, (410, {})]
        else:
            api.watch_scripts["pods"] = [[{"type": "ERROR", "object": {"code": 410, "reason": "Expired"}}]]

        api.hooks[("pods", 2)] = lambda: api.objects.update(pods=[pod("a")])  # deleted unseen

    _, _, found = run(tmp_path, setup, during=2.0)
    assert found.gaps("ResourceVersionExpired")
    assert [r["resource"]["name"] for r in found.of("ResourceChange") if r["change"] == "deleted"] == ["b"]


def test_watch_disconnect_is_recorded_with_start_and_end(tmp_path):
    def setup(api):
        api.watch_scripts["pods"] = ["drop"]

    _, _, found = run(tmp_path, setup, during=2.5)
    gap = found.gaps("ConnectionLost", "watch")[0]
    assert gap["started"] and gap["ended"] and gap["resource"]["kind"] == "Pod"


def test_log_resumes_without_duplicates_or_partial_lines(tmp_path):
    first = lines("INFO one", "INFO two") + [f"{stamp(3)} INFO thr"]  # connection dies mid-line
    again = lines("INFO one", "INFO two", "INFO three", "INFO four")

    def setup(api):
        api.objects["pods"] = [pod("a")]
        api.logs[("a", "app")] = [(first, "drop"), (again, "hang")]

    api, summary, found = run(tmp_path, setup, during=3.0)
    assert [t.split(" ", 1)[1] for t in found.logs[("a", "app", 0, False)]] == [
        "INFO one", "INFO two", "INFO three", "INFO four"]
    assert found.gaps("ConnectionLost", "logs")[0]["ended"] and "log_gaps" in summary.notes
    assert [int(p.get("sinceSeconds", 0)) > 0 for r, p, _ in api.requests if r == "log"] == [False, True]
    assert not found.gaps("NoOverlapAfterReconnect")


def test_lost_lines_across_a_reconnect_are_flagged(tmp_path):
    def setup(api):
        api.objects["pods"] = [pod("a")]
        api.logs[("a", "app")] = [(lines("INFO one"), "drop"), (lines("INFO much later", start=500), "hang")]

    _, _, found = run(tmp_path, setup, during=3.0)
    assert found.gaps("NoOverlapAfterReconnect")


def test_redaction_holds_across_reconnects(tmp_path):
    key = ["-----BEGIN PRIVATE KEY-----", "CANARYKEYBODYaaaaaaaa1111", "CANARYKEYBODYbbbbbbbb2222",
           "-----END PRIVATE KEY-----"]
    first = lines(key[0], key[1]) + [f"{stamp(3)} CANARYKEYBODYbbb"]
    again = lines(*key, "client_secret:", "CANARYNEXTLINE9", "Password=CANARYPASS-123;", "INFO done")
    split = [f"{stamp(20)} INFO token=CANARYTOK", "ENVALUE123"]

    def setup(api):
        api.objects["pods"] = [pod("a"), pod("b")]
        api.logs[("a", "app")] = [(first, "drop"), (again, "hang")]
        api.logs[("b", "app")] = [(split, "drop"), (lines("token=CANARYTOKENVALUE123", start=20), "hang")]

    _, _, found = run(tmp_path, setup, during=3.0)
    assert "INFO done" in found.text() and b"CANARY" not in found.everything()


def test_facts_only_never_requests_logs(tmp_path):
    def setup(api):
        api.objects["pods"] = [pod("a")]
        api.objects["events"] = [{
            "metadata": {"uid": "e1", "name": "e1"}, "involvedObject": {"kind": "Pod", "name": "a", "uid": "uid-a"},
            "reason": "BackOff", "type": "Warning", "lastTimestamp": "2030-01-01T00:00:00Z",
            "message": "CANARY-EVENT-MESSAGE",
        }]

    api, _, found = run(tmp_path, setup, facts_only=True)
    assert api.count("log") == 0 and not found.logs
    assert found.of("KubeEvent")[0]["message"] is None and b"CANARY" not in found.everything()


def test_events_of_unrelated_objects_are_not_stored(tmp_path):
    def setup(api):
        api.objects["events"] = [{
            "metadata": {"uid": "e1", "name": "e1"}, "involvedObject": {"kind": "Pod", "name": "other", "uid": "zz"},
            "reason": "BackOff", "type": "Warning", "lastTimestamp": "2030-01-01T00:00:00Z",
            "message": "CANARY-UNRELATED",
        }]

    _, _, found = run(tmp_path, setup)
    assert not found.of("KubeEvent") and b"CANARY" not in found.everything()


def test_previous_instance_is_fetched_when_it_was_not_captured(tmp_path):
    terminated = {"terminated": {"exitCode": 1, "reason": "Error", "finishedAt": "2030-01-01T00:00:00Z"}}

    def setup(api):
        api.logs[("a", "app", "previous")] = [(lines("FATAL previous instance"), "eof")]
        event = {"type": "ADDED", "object": pod("a", restarts=1, state={"waiting": {"reason": "CrashLoopBackOff"}},
                                                last=terminated)}
        api.watch_scripts["pods"] = [[event]]
        api.logs[("a", "app")] = [(lines("FATAL current instance"), "eof")]

    api, _, found = run(tmp_path, setup, during=2.0)
    assert api.count("log", previous="True") == 1
    assert "previous instance" in "".join(found.logs[("a", "app", 0, True)])
    assert any(t["exit_code"] == 1 for t in found.of("StateTransition"))


def test_150_containers_stay_within_the_stream_budget(tmp_path):
    def setup(api):
        api.objects["pods"] = [pod(f"p{i:02d}", ("c0", "c1", "c2", "c3", "c4")) for i in range(30)]
        for i in range(30):
            for c in range(5):
                api.logs[(f"p{i:02d}", f"c{c}")] = [(lines(f"INFO {i}/{c}"), "hang")]

    api, _, found = run(tmp_path, setup, during=10.0)
    assert len(found.logs) == 50 and api.count("log") == 50
    assert len(found.gaps("StreamLimit")) == 100
    assert api.count("pods", watch="True") >= 1


def test_flooding_input_is_bounded(tmp_path):
    flood = "".join(f"{stamp(i, ahead=30)} INFO line {i} " + "x" * 200 + "\n" for i in range(20000))

    def setup(api):
        api.objects["pods"] = [pod("a")]
        api.logs[("a", "app")] = [([flood], "hang")]

    _, _, found = run(tmp_path, setup, during=8.0)
    kept = found.logs[("a", "app", 0, False)]
    assert len(kept) <= 2000 and "line 0 " in kept[0] and "line 19999 " in "".join(kept[-600:])
    assert found.gaps("OldLinesDiscarded") and len(found.everything()) < 1_500_000


def test_an_oversized_line_in_a_flood(tmp_path):
    flood = "".join(f"{stamp(i)} INFO line {i} " + "x" * 200 + "\n" for i in range(20000))
    huge = f"{stamp(1)} " + "y" * 300_000 + "\n"

    def setup(api):
        api.objects["pods"] = [pod("a")]
        api.logs[("a", "app")] = [([huge, flood], "hang")]

    _, _, found = run(tmp_path, setup, during=8.0)
    # everything after the oversized line is withheld: it could have opened a secret
    assert not found.logs and found.gaps("ContextLost")[0]["count"] == 20000 and found.gaps("OversizedLines")
    assert len(found.everything()) < 1_500_000


def test_unreachable_cluster_is_reported_and_bounded(tmp_path):
    async def main():
        observation = kube.create()
        async with FakeApi() as api:
            path = api.kubeconfig(tmp_path)
        spec = ObservationSpec(("x",), False, 5.0, ("ns",), "app=x", path, None, str(tmp_path / "out"))
        await observation.start(spec)
        await observation.command_finished(1)
        return await observation.finish(5.0)

    summary = asyncio.run(main())
    assert "cluster_unreachable" in summary.notes


def test_a_failing_container_preempts_a_healthy_stream(tmp_path, monkeypatch):
    monkeypatch.setattr(kube, "LogCollector", functools.partial(kube.LogCollector, max_streams=1))
    bad = pod("b", restarts=1)
    bad["status"]["containerStatuses"][0]["ready"] = False

    def setup(api):
        api.objects["pods"] = [pod("a")]
        api.watch_scripts["pods"] = [[{"type": "ADDED", "object": bad}]]
        api.logs[("a", "app")] = [(lines("INFO healthy"), "hang")]
        api.logs[("b", "app")] = [(lines("FATAL failing"), "hang")]

    _, _, found = run(tmp_path, setup, during=2.0)
    assert "FATAL failing" in found.text() and found.gaps("Preempted")[0]["resource"]["name"] == "a"


def test_silence_is_told_apart_from_failure_and_from_not_knowing(tmp_path, monkeypatch):
    monkeypatch.setattr(logs_module, "SILENT_SECONDS", 0.3)

    def setup(api):
        api.objects["pods"] = [pod(name) for name in ("reopened", "quiet", "stalled", "unsure")]
        api.logs[("reopened", "app")] = [([], "hang"), (lines("INFO after reopening"), "hang")]
        api.logs[("stalled", "app", "read")] = [(lines("INFO only the node had this password=CANARYSTALL1"), "eof")]
        api.logs[("unsure", "app", "read")] = [([], "hang")]

    api, summary, found = run(tmp_path, setup, during=2.0)
    assert "INFO after reopening" in found.text() and "only the node had this" in found.text()
    assert api.count("log", pod="quiet", follow="True") == 2  # reopened once, never more
    named = {g["resource"]["name"]: (g["reason"], g["status"]) for g in found.gaps(source="logs")
             if g["reason"] not in ("ObservationEnded", "TimeBoundaryUnverified")}
    assert named == {"stalled": ("StreamDeliveredNothing", "interrupted"),
                     "unsure": ("LogAvailabilityUnknown", "unknown")}
    assert "log_availability_unknown" in summary.notes and "log_gaps" in summary.notes


def test_a_quiet_application_is_not_reported_as_a_collection_problem(tmp_path, monkeypatch):
    monkeypatch.setattr(logs_module, "SILENT_SECONDS", 0.3)

    def setup(api):
        api.objects["pods"] = [pod("quiet")]

    _, summary, found = run(tmp_path, setup)
    assert [g["reason"] for g in found.gaps(source="logs")] == ["ObservationEnded"]
    assert not {"log_gaps", "log_availability_unknown"} & set(summary.notes)
