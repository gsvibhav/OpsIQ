"""Turn analysed evidence into report.json, report.md and a few terminal lines."""

from __future__ import annotations

import json
import re
from dataclasses import asdict
from pathlib import Path
from typing import Any

from ..analyze.findings import Evidence, Finding, analyse
from ..evidence import SCHEMA_VERSION, RunStore

TERMINAL_WORKLOADS = 5
TERMINAL_FINDINGS = 3
LIMITATIONS = [
    "Findings are possible causes drawn from timing and status codes; none is a confirmed root cause.",
    "Logs are never complete by guarantee. A log rotated before it was first read looks complete, and a "
    "secret whose beginning was in the rotated part can be stored.",
    "Secret redaction is best-effort; personal data is not redacted.",
    "Healthy means every replica stayed ready for a short period; a later failure is not seen.",
]
SHARING_WARNING = ("> **Check before sharing.** This report quotes application log lines or cluster messages. "
                   "Secret redaction is best-effort, so read them first. A run with `--facts-only` quotes none.")
_REASONS = {
    "Stable": "all replicas ready and stable", "JobComplete": "job completed", "PodSucceeded": "pod succeeded",
    "RolloutIncomplete": "rollout not complete", "NotStableYet": "not ready for long enough to judge",
    "NotReady": "pod not ready", "JobRunning": "job still running", "Removed": "removed before it could be judged",
    "NotObserved": "not observed", "RolledBack": "rolled back before any failure was seen",
}


def _reason(code: str) -> str:
    return _REASONS.get(code, code)


def _document(evidence: Evidence, exit_code: int, health: str, notes: tuple[str, ...], run: Path) -> dict[str, Any]:
    intent = evidence.intent or {}
    workloads = []
    for item in evidence.health:
        link = evidence.attribution.get(item["resource"].get("uid") or "", {})
        workloads.append({
            "kind": item["resource"]["kind"], "namespace": item["resource"]["namespace"],
            "name": item["resource"]["name"], "attribution": item["confidence"], "causal": link.get("causal"),
            "identity": link.get("identity"), "revision": link.get("revision"),
            "attempted": {"health": item["attempted"], "reason": item["attempted_reason"]},
            "current": {"health": item["current"], "reason": item["current_reason"]},
            "rolled_back": item["rolled_back"],
        })
    return {
        "schema_version": SCHEMA_VERSION,
        "run": run.name,
        "command": {"tool": intent.get("tool"), "verb": intent.get("verb"), "release": intent.get("release"),
                    "namespaces": intent.get("namespaces", []), "exit_code": exit_code},
        "health": health,
        "workloads": workloads,
        "findings": [asdict(f) for f in evidence.findings],
        "evidence": {
            "logs_collected": evidence.logs_collected,
            "gaps": [{k: g.get(k) for k in ("source", "status", "reason", "resource", "container", "count")}
                     for g in evidence.gaps],
        },
        "notes": list(notes),
        "limitations": LIMITATIONS,
    }


def _block(lines: list[str]) -> list[str]:
    """Untrusted text as an indented code block: nothing inside it is read as Markdown."""
    return ["", *[f"    {part}" for line in lines for part in (line.splitlines() or [""])], ""]


def _link(finding: Finding) -> str:
    text = f"Link to this run: {finding.run_confidence}"
    if finding.causal:
        text += f"; as a cause of the failure: {finding.causal}"
    return text


def _markdown(document: dict[str, Any], evidence: Evidence) -> str:
    command = document["command"]
    what = " ".join(str(v) for v in (command["tool"], command["verb"], command["release"]) if v)
    out = ["# OpsIQ deployment report", "",
           f"- Command: {what or 'not recognised'} (exit code {command['exit_code']})",
           f"- Namespaces: {', '.join(command['namespaces']) or 'none'}",
           f"- Health of the attempted revision: **{document['health']}**", ""]
    if any(f.logs or f.messages for f in evidence.findings):
        out += [SHARING_WARNING, ""]
    out += ["## Workloads", ""]
    if document["workloads"]:
        out += ["| Workload | Attempted revision | Running now | Rolled back | Link to this run |",
                "|---|---|---|---|---|"]
        for w in document["workloads"]:
            out.append(
                f"| {w['kind']} {w['namespace']}/{w['name']} "
                f"| {w['attempted']['health']}: {_reason(w['attempted']['reason'])} "
                f"| {w['current']['health']}: {_reason(w['current']['reason'])} "
                f"| {'yes' if w['rolled_back'] else 'no'} | {w['attribution']} |")
    else:
        out.append("No workload could be attributed to this command.")
    out += ["", "## Findings", ""]
    if not evidence.findings:
        out.append("No failure was recognised. This does not show that nothing went wrong.")
    for number, finding in enumerate(evidence.findings, 1):
        where = f"{finding.kind} {finding.namespace}/{finding.name}"
        if finding.container:
            where += f", container {finding.container}"
        out += [f"### {number}. {finding.title} ({finding.code})", "",
                f"- Resource: {where}",
                f"- Pods: {', '.join(finding.pods[:5]) or 'none'}",
                f"- Seen: {finding.first_at} to {finding.last_at}",
                f"- {_link(finding)}", "",
                "**Observed**", ""]
        out += [f"- {fact}" for fact in finding.facts]
        if finding.messages:
            out += ["", "Cluster messages:", *_block(finding.messages)]
        if finding.logs:
            out += ["", "Application log lines:"]
            for excerpt in finding.logs:
                source = f"{excerpt.namespace}/{excerpt.pod} / {excerpt.container}"
                source += f", instance after {excerpt.restart_count} restart(s)"
                if not excerpt.time_verified:
                    source += " (time unverified: may include output from before this command)"
                out += ["", f"{source}, seen {excerpt.occurrences} time(s), "
                        f"{excerpt.first_at} to {excerpt.last_at}:", *_block(excerpt.lines)]
        out += ["", f"**Inferred:** {finding.inference}", ""]
    out += ["## Evidence limits", ""]
    if evidence.facts_only:
        out.append("- Application logs and event messages were not collected (facts-only).")
    elif not evidence.logs_collected:
        out.append("- Application logs were not collected, as requested (`--no-logs` or `OPSIQ_NO_LOGS`).")
    gaps: dict[tuple[str, str], int] = {}
    for gap in evidence.gaps:
        gaps[(gap["source"], gap["reason"])] = gaps.get((gap["source"], gap["reason"]), 0) + gap["count"]
    out += [f"- Gap: {source}, {reason} ({count})" for (source, reason), count in sorted(gaps.items())]
    out += [f"- {line}" for line in LIMITATIONS]
    return "\n".join(out) + "\n"


def _terminal(document: dict[str, Any], evidence: Evidence, show_excerpts: bool) -> list[str]:
    lines = []
    for w in document["workloads"][:TERMINAL_WORKLOADS]:
        attempted = f"{w['attempted']['health']} ({_reason(w['attempted']['reason'])})"
        line = f"{w['kind']} {w['namespace']}/{w['name']}: {attempted}"
        if w["rolled_back"]:
            line += f"; rolled back, now {w['current']['health']} ({_reason(w['current']['reason'])})"
        lines.append(line)
    if len(document["workloads"]) > TERMINAL_WORKLOADS:
        lines.append(f"... and {len(document['workloads']) - TERMINAL_WORKLOADS} more workloads")
    for finding in evidence.findings[:TERMINAL_FINDINGS]:
        subject = f"{finding.namespace}/{finding.name}" + (f"/{finding.container}" if finding.container else "")
        lines.append(f"possible cause: {finding.title} [{finding.code}] in {subject}")
        if finding.logs:
            first = next((t for t in finding.logs[0].lines if t.strip()), "")
            top = finding.logs[0]
            when = "" if top.time_verified else ", time unverified"
            what = re.sub(r"[^ -~]", "?", first)[:160] if show_excerpts else "see report.md"
            lines.append(f"    logged {top.occurrences}x (restart {top.restart_count}{when}): {what}")
        elif finding.messages and (show_excerpts or finding.code != "ProbeFailure"):  # probes print app output
            lines.append(f"    cluster: {re.sub(r'[^ -~]', '?', finding.messages[0])[:160]}")
    if len(evidence.findings) > TERMINAL_FINDINGS:
        lines.append(f"... and {len(evidence.findings) - TERMINAL_FINDINGS} more findings in the report")
    lines.append("full report: report.md and report.json in the evidence directory")
    return lines


def build_report(
    store: RunStore, exit_code: int, health: str, notes: tuple[str, ...], show_excerpts: bool = False
) -> tuple[str, ...]:
    """Write both report files into the run directory and return the terminal lines."""
    evidence = analyse(store.path)
    document = _document(evidence, exit_code, health, notes, store.path)
    written = store.write_report("report.json", json.dumps(document, indent=1, ensure_ascii=True) + "\n")
    written = store.write_report("report.md", _markdown(document, evidence)) and written
    if not written:
        raise OSError("report not written")
    return tuple(_terminal(document, evidence, show_excerpts))
