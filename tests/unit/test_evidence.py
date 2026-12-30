import json
import os
import stat

import pytest

from opsiq.evidence import (
    ContainerRef,
    EvidenceStatus,
    Gap,
    KubeEvent,
    Limits,
    LogLine,
    ResourceRef,
    RunStore,
    StateTransition,
    StoreUnavailable,
)
from opsiq.security import SafeText, StreamSanitizer, sanitize_text
from tests.fixtures.redaction.corpus import MULTI_LINE, SINGLE_LINE, C

POD = ResourceRef("Pod", "qa", "web-api-1", "uid-1")
BOX = ContainerRef(POD, "api", image="registry.example.invalid/web:1.2")
AT = "2026-12-23T09:00:00Z"


def line(text, container=BOX):
    return LogLine(container, sanitize_text(text), at=AT)


def everything(path):
    return b"".join(p.read_bytes() for p in path.rglob("*") if p.is_file())


def log_text(store):
    return "".join(json.loads(x)["text"] + "\n" for p in sorted(store.path.glob("logs/*")) for x in p.open())


def test_raw_strings_cannot_enter_evidence():
    with pytest.raises(TypeError) as err:
        LogLine(BOX, f"password={C}")
    assert C not in str(err.value)
    with pytest.raises(TypeError):
        KubeEvent(POD, "Unhealthy", "Warning", AT, message=f"{C}")
    with pytest.raises(TypeError):
        Gap("logs", EvidenceStatus.TRUNCATED, "SizeLimit", detail=f"{C}")
    with pytest.raises(TypeError):
        SafeText("forged")


def test_store_accepts_only_evidence_models(tmp_path):
    store = RunStore.create(tmp_path / "out")
    for bad in (f"password={C}", {"text": C}, b"x", sanitize_text("x")):
        with pytest.raises(TypeError) as err:
            store.add(bad)
        assert C not in str(err.value)
    with pytest.raises(TypeError):
        store.add_gap({"detail": C})


@pytest.mark.parametrize("value", ["has space", "a/b", "##vso[x]", "eyJhbGciOi.eyJzdWIiOi.sig", "", "x\n"])
def test_identifiers_are_validated_without_echoing_values(value):
    with pytest.raises(ValueError) as err:
        ResourceRef("Pod", "qa", value)
    assert not value or value not in str(err.value)


def test_canary_sweep_of_every_written_file(tmp_path, capsys):
    store = RunStore.create(tmp_path / "out")
    stream = StreamSanitizer()
    raw = "".join(t + "\n" for _, t, _ in SINGLE_LINE) + "".join("\n".join(ls) + "\n" for _, ls, _ in MULTI_LINE)
    for i in range(0, len(raw.encode()), 7):
        for safe in stream.feed(raw.encode()[i : i + 7]):
            store.add(LogLine(BOX, safe))
    for _, text, _ in SINGLE_LINE:
        store.add(KubeEvent(POD, "Unhealthy", "Warning", AT, message=sanitize_text(text)))
        store.add_gap(Gap("logs", EvidenceStatus.INTERRUPTED, "StreamError", resource=POD, detail=sanitize_text(text)))
    assert store.close()
    data = everything(store.path)
    assert data and C.encode() not in data and b"two words" not in data and b"quoted spaces" not in data
    assert C not in "".join(capsys.readouterr())


def test_permissions_ignore_umask(tmp_path):
    old = os.umask(0)
    try:
        store = RunStore.create(tmp_path / "out")
        store.add(line("x"))
        store.add(StateTransition(BOX, "waiting", AT, reason="CrashLoopBackOff"))
        store.close()
    finally:
        os.umask(old)
    for path in [tmp_path / "out", store.path, *store.path.rglob("*")]:
        assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600), path


def test_symlinked_output_directory_is_refused(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    with pytest.raises(StoreUnavailable):
        RunStore.create(tmp_path / "link")


def test_symlinked_evidence_file_is_not_followed(tmp_path):
    store = RunStore.create(tmp_path / "out")
    victim = tmp_path / "victim"
    victim.write_text("keep")
    (store.path / "records.jsonl").symlink_to(victim)
    assert store.add(KubeEvent(POD, "BackOff", "Warning", AT)) is False
    assert victim.read_text() == "keep" and store.degraded


def test_unwritable_base_reports_without_path(tmp_path):
    (tmp_path / "file").write_text("")
    with pytest.raises(StoreUnavailable) as err:
        RunStore.create(tmp_path / "file")
    assert str(tmp_path) not in str(err.value)


def test_per_container_limit_keeps_first_and_newest_lines(tmp_path):
    limits = Limits(log_lines_per_container=40, log_bytes_per_container=20_000)
    store = RunStore.create(tmp_path / "out", limits=limits)
    for i in range(1000):
        store.add(line(f"line-{i:04d}"))
    kept = log_text(store).split()
    assert kept[0] == "line-0000" and "line-0999" in kept and len(kept) <= 40
    assert sum(p.stat().st_size for p in store.path.glob("logs/*")) <= 20_000
    gap = next(g for g in store.gaps if g.reason == "OldLinesDiscarded")
    assert gap.status is EvidenceStatus.TRUNCATED and gap.count + len(kept) == 1000


def test_total_limit_leaves_room_for_facts(tmp_path):
    store = RunStore.create(tmp_path / "out", limits=Limits(total_bytes=20_000))
    for n in range(20):
        box = ContainerRef(ResourceRef("Pod", "qa", f"p{n}", f"u{n}"), "api")
        for _ in range(20):
            store.add(line("x" * 100, box))
    assert store.add(KubeEvent(POD, "BackOff", "Warning", AT))
    store.close()
    assert sum(p.stat().st_size for p in store.path.rglob("*.jsonl")) <= 20_000
    assert any(g.reason == "TotalSizeLimit" for g in store.gaps)


def test_bookkeeping_is_bounded(tmp_path):
    store = RunStore.create(tmp_path / "out", limits=Limits(containers=3, gaps=5))
    for n in range(50):
        box = ContainerRef(ResourceRef("Pod", "qa", f"p{n}", f"u{n}"), "api")
        store.add(line("x", box))
    assert len(store._logs) == 3 and len(store.gaps) == 5
    store.close()
    assert json.loads((store.path / "manifest.json").read_text())["gap_overflow"] == 42


def test_oversized_record_is_rejected_and_recorded(tmp_path):
    store = RunStore.create(tmp_path / "out", limits=Limits(record_bytes=300))
    assert not store.add(line("y" * 1000))
    assert store.gaps[0].reason == "RecordTooLarge"


def test_write_failure_degrades_without_raising(tmp_path, monkeypatch):
    store = RunStore.create(tmp_path / "out")
    store.add(KubeEvent(POD, "BackOff", "Warning", AT))
    real = os.write

    def disk_full(fd, data):
        real(fd, bytes(data[:5]))
        monkeypatch.setattr(os, "write", fail)
        return 5

    def fail(fd, data):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(os, "write", disk_full)
    assert store.add(KubeEvent(POD, "Unhealthy", "Warning", AT)) is False
    assert store.close() is False and store.degraded
    monkeypatch.undo()
    records = (store.path / "records.jsonl").read_text().splitlines()
    assert len(records) == 1 and json.loads(records[0])["reason"] == "BackOff"  # no half record
    assert any(g.reason == "WriteFailed" for g in store.gaps)


def test_facts_only_stores_no_log_or_message_text(tmp_path):
    store = RunStore.create(tmp_path / "out", facts_only=True)
    assert store.add(line("APPLICATION-LOG-MARKER")) is False
    store.add(KubeEvent(POD, "Unhealthy", "Warning", AT, message=sanitize_text("EVENT-TEXT-MARKER")))
    store.add_gap(Gap("logs", EvidenceStatus.UNAVAILABLE, "FactsOnly", detail=sanitize_text("GAP-TEXT-MARKER")))
    store.close()
    data = everything(store.path)
    assert b"MARKER" not in data and b"Unhealthy" in data


def test_manifest_is_versioned_and_hashed(tmp_path):
    store = RunStore.create(tmp_path / "out")
    store.add(line("hello"))
    store.close()
    manifest = json.loads((store.path / "manifest.json").read_text())
    assert manifest["schema_version"] == "1.1" and manifest["records"] == 0
    assert list(manifest["files"]) == ["logs/c0001.head.jsonl"]
    record = json.loads((store.path / "logs/c0001.head.jsonl").read_text())
    assert record["v"] == "1.1" and record["container"]["pod"]["uid"] == "uid-1"
    assert store.add(line("after close")) is False
