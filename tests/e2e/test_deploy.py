"""Unmodified Helm and kubectl commands: target resolution, rendering and attribution."""

import json
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from . import cluster

SYNTH = str(cluster.ROOT / "tests/fixtures/charts/synthapp")
HELM3 = os.environ.get("OPSIQ_HELM", str(cluster.ROOT / ".dev/tools/helm3/darwin-arm64/helm"))
HELM4 = os.environ.get("OPSIQ_HELM4") or shutil.which("helm")
HELMS = {"helm3": (HELM3, "--atomic"), "helm4": (HELM4, "--rollback-on-failure")}
REPEATS = int(os.environ.get("OPSIQ_REPEATS", "20"))


def observe(output, run, *, options=(), env=None, stdin=None, cwd=None, timeout=300, logs=True):
    """``opsiq observe`` with no scope given: everything comes from the command."""
    code = "from opsiq.cli.main import main; main()"
    off = [] if logs else ["--no-logs"]
    argv = [sys.executable, "-c", code, "observe", "--output-dir", str(output), *off, *cluster.identity(options),
            "--", *run]
    cluster.note_identity(cluster.who(argv))
    began = time.monotonic()
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                            env={**cluster.environment(), **(env or {})}, stdin=stdin,
                            cwd=str(cwd or output.parent))
    result.seconds = time.monotonic() - began
    return result


def helm(namespace, *args, binary=HELM3):
    return [binary, "--kube-context", cluster.CONTEXT, *args, "-n", namespace]


def kubectl(*args):
    return ["kubectl", "--context", cluster.CONTEXT, *args]


def attributed(found):
    """Final confidence of each resource."""
    latest = {}
    for record in found.of("Attribution"):
        ref = record["resource"]
        latest[(ref["kind"], ref["namespace"], ref["name"])] = (record["confidence"], record["reason"])
    return latest


def workloads(found, kind="Deployment"):
    return {name: verdict for (k, _, name), verdict in attributed(found).items() if k == kind}


def pods_logged(found):
    return {pod for pod, *_ in found.logs}


def simple(namespace, name, message, **extra):
    main = cluster.container("api", f"echo 'INFO {message}'; sleep 3600")
    return cluster.deployment(namespace, name, [main], release=name, **extra)


def write(path, *objects):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n---\n".join(json.dumps(o) for o in objects))
    return str(path)


def evidence_without_canary(found, result, canary):
    assert canary.encode() not in found.everything()
    assert canary not in result.stdout + result.stderr


# ------------------------------------------------------------------ Helm
@pytest.mark.parametrize("version", ["helm3", "helm4"])
def test_install_then_upgrade_is_matched(namespace, output, version):
    binary, _ = HELMS[version]
    install = helm(namespace, "install", "app", SYNTH, "--wait", "--timeout", "90s", binary=binary)
    result = observe(output, install)
    assert result.returncode == 0, result.stderr
    found = cluster.Evidence(output)
    assert workloads(found) == {"app-api": ("matched", "TemplateAgrees")}, attributed(found)
    assert "dependencies reachable" in found.text("api")
    assert found.of("DeploymentIntent")[0]["release"] == "app"
    assert "matched" in result.stderr

    second = output.parent / "upgrade"
    upgrade = helm(namespace, "upgrade", "--install", "app", SYNTH, "--set", "revisionNote=v2", "--wait",
                   "--timeout", "90s", binary=binary)
    result = observe(second, upgrade)
    assert result.returncode == 0, result.stderr
    found = cluster.Evidence(second)
    assert workloads(found)["app-api"][0] == "matched", attributed(found)
    sets = [v for v in workloads(found, "ReplicaSet").values() if v[0] == "matched"]
    assert len(sets) == 1, attributed(found)
    assert "dependencies reachable" in found.text("api")


@pytest.mark.parametrize("version", ["helm3", "helm4"])
def test_rollback_on_failure_keeps_the_evidence(namespace, output, version):
    binary, flag = HELMS[version]
    cluster_env = helm(namespace, "install", "app", SYNTH, "--wait", "--timeout", "90s", binary=binary)
    subprocess.run(cluster_env, check=True, capture_output=True)
    upgrade = helm(namespace, "upgrade", "app", SYNTH, "--set", "mode=dbauth", flag, "--timeout", "30s",
                   binary=binary)
    result = observe(output, upgrade)
    assert result.returncode == 1, result.stderr
    found = cluster.Evidence(output)
    assert "SqlException: Login failed" in found.text("api"), found.logs.keys()
    assert workloads(found)["app-api"][0] == "matched", attributed(found)
    assert causes(found)["app-api"] == "probable"
    assert "none is a confirmed root cause" in result.stderr
    assert b"FAKE-Pa55w0rd" not in found.everything()
    assert "##vso[" not in result.stderr
    # kept in the private files, not printed into what may be a CI job log
    for name in ("report.md", "report.json"):
        assert "SqlException" in (found.path / name).read_text()
        assert (found.path / name).stat().st_mode & 0o777 == 0o600
    assert found.path.stat().st_mode & 0o777 == 0o700
    assert "SqlException" not in result.stderr and "see report.md" in result.stderr


def test_hook_is_attributed_and_its_log_kept(namespace, output):
    install = helm(namespace, "install", "app", SYNTH, "--set", "hookFail=true", "--timeout", "60s")
    result = observe(output, install)
    assert result.returncode == 1, result.stderr
    found = cluster.Evidence(output)
    assert workloads(found, "Job")["app-premigrate"][0] == "matched", attributed(found)
    assert "HookError: synthetic" in found.text("hook")


def fake_helm(folder, on_template):
    """A ``helm`` whose rendering misbehaves; everything else is the real one."""
    script = folder / "bin" / "helm"
    script.parent.mkdir()
    script.write_text(f'#!/bin/sh\nfor a in "$@"; do [ "$a" = template ] && {{ {on_template}; }}; done\n'
                      f'echo started >> "{folder}/started"\nexec "{HELM3}" "$@"\n')
    script.chmod(0o755)
    return str(script)


@pytest.mark.parametrize(("on_template", "note"), [
    ("echo FAKE-canary-preflight >&2; exit 1", "rendering failed"),
    ("exec sleep 30", "rendering timed out"),
], ids=["failed", "hung"])
def test_rendering_failure_neither_stops_nor_delays_the_command(namespace, output, on_template, note):
    binary = fake_helm(output.parent, on_template)
    install = helm(namespace, "install", "app", SYNTH, "--wait", "--timeout", "90s", binary=binary)
    began = time.time()
    result = observe(output, install)
    assert result.returncode == 0, result.stderr
    delay = (output.parent / "started").stat().st_mtime - began
    print(f"\ncommand started after {delay:.2f}s, total {result.seconds:.1f}s")
    assert delay < 4.5
    assert note in result.stderr
    found = cluster.Evidence(output)
    assert workloads(found)["app-api"] == ("probable", "ReleaseMetadata"), attributed(found)
    assert "dependencies reachable" in found.text("api")
    assert found.gaps(source="preflight")
    evidence_without_canary(found, result, "FAKE-canary-preflight")


def recording_helm(folder):
    """A ``helm`` that notes the arguments of every invocation."""
    script = folder / "bin" / "helm"
    script.parent.mkdir()
    script.write_text(f'#!/bin/sh\necho "$@" >> "{folder}/argv"\nexec "{HELM3}" "$@"\n')
    script.chmod(0o755)
    return str(script)


def renders(folder):
    lines = (folder / "argv").read_text().splitlines()
    return [line for line in lines if line.startswith("template ")]


def test_rendering_never_repeats_credentials(namespace, output):
    binary = recording_helm(output.parent)
    install = helm(namespace, "install", "app", SYNTH, "--username", "u", "--password", "FAKE-canary-repo-94",
                   "--set", "revisionNote=v9", "--wait", "--timeout", "90s", binary=binary)
    result = observe(output, install)
    assert result.returncode == 0, result.stderr
    assert len(renders(output.parent)) == 1
    assert "FAKE-canary-repo-94" not in renders(output.parent)[0]
    found = cluster.Evidence(output)
    assert workloads(found)["app-api"][0] == "matched", attributed(found)
    evidence_without_canary(found, result, "FAKE-canary-repo-94")


@pytest.mark.parametrize(("flags", "options", "note"), [
    (("--set-string", "password=FAKE-canary-set-95"), (), "repeat sensitive values"),
    ((), ("--no-preflight",), "rendering is disabled"),
], ids=["sensitive-set", "disabled"])
def test_rendering_can_be_skipped_and_the_command_still_runs(namespace, output, flags, options, note):
    binary = recording_helm(output.parent)
    install = helm(namespace, "install", "app", SYNTH, *flags, "--wait", "--timeout", "90s", binary=binary)
    result = observe(output, install, options=options)
    assert result.returncode == 0, result.stderr
    assert note in result.stderr and renders(output.parent) == []
    found = cluster.Evidence(output)
    assert workloads(found)["app-api"] == ("probable", "ReleaseMetadata"), attributed(found)
    assert found.gaps(source="preflight") and "dependencies reachable" in found.text("api")
    evidence_without_canary(found, result, "FAKE-canary-set-95")


def test_sensitive_values_are_not_stored_or_printed(namespace, output):
    values = output.parent / "values.yaml"
    values.write_text("revisionNote: FAKE-canary-values-file-91\nextraSecret: FAKE-canary-unused-92\n")
    install = helm(namespace, "install", "app", SYNTH, "-f", str(values), "--set-string",
                   "note=FAKE-canary-set-93", "--wait", "--timeout", "90s")
    result = observe(output, install)
    assert result.returncode == 0, result.stderr
    found = cluster.Evidence(output)
    assert workloads(found)["app-api"][0] == "matched"
    for canary in ("FAKE-canary-values-file-91", "FAKE-canary-unused-92", "FAKE-canary-set-93"):
        evidence_without_canary(found, result, canary)


# ------------------------------------------------------------------ kubectl
def test_one_and_several_files(namespace, output):
    one = write(output.parent / "one.yaml", simple(namespace, "one", "from one"))
    two = write(output.parent / "two.yaml", simple(namespace, "two", "from two"))
    result = observe(output, kubectl("apply", "-f", one, "-f", two))
    assert result.returncode == 0, result.stderr
    assert result.stdout.count("created") == 2
    found = cluster.Evidence(output)
    assert {n: v[0] for n, v in workloads(found).items()} == {"one": "matched", "two": "matched"}
    assert "from one" in found.text() and "from two" in found.text()


@pytest.mark.parametrize("recursive", [False, True])
def test_directory(namespace, output, recursive):
    folder = output.parent / "m"
    write(folder / "top.yaml", simple(namespace, "top", "top"))
    write(folder / "deeper" / "low.yaml", simple(namespace, "low", "low"))
    run = kubectl("apply", "-f", str(folder), *(["-R"] if recursive else []))
    result = observe(output, run)
    assert result.returncode == 0, result.stderr
    found = cluster.Evidence(output)
    assert set(workloads(found)) == ({"top", "low"} if recursive else {"top"}), attributed(found)


@pytest.mark.missing_permission  # the Role is not granted in "default", where -k first looks
def test_kustomize(namespace, output):
    folder = output.parent / "k"
    write(folder / "d.yaml", simple("ignored", "web", "kustomized"))
    (folder / "kustomization.yaml").write_text(f"namespace: {namespace}\nnamePrefix: qa-\nresources: [d.yaml]\n")
    result = observe(output, kubectl("apply", "-k", str(folder)))
    assert result.returncode == 0, result.stderr
    found = cluster.Evidence(output)
    assert workloads(found)["qa-web"][0] == "matched", attributed(found)
    assert "kustomized" in found.text()
    refused = {g["resource"]["namespace"] for g in found.gaps("Forbidden")}
    assert refused == ({"default"} if cluster.READONLY else set()), found.manifest["gaps"]
    assert "(RBAC)" not in result.stderr
    assert json.loads((found.path / "report.json").read_text())["health"] == "healthy", result.stderr


def test_standard_input_from_a_file_is_inspected_and_still_reaches_kubectl(namespace, output):
    path = write(output.parent / "in.yaml", simple(namespace, "piped", "from stdin"))
    with open(path) as handle:
        result = observe(output, kubectl("apply", "-f", "-"), stdin=handle)
    assert result.returncode == 0, result.stderr
    assert "piped created" in result.stdout
    found = cluster.Evidence(output)
    assert workloads(found)["piped"][0] == "matched"


def test_standard_input_from_a_pipe_is_left_alone(namespace, output):
    text = json.dumps(simple(namespace, "piped", "from a pipe"))
    code = "from opsiq.cli.main import main; main()"
    base = [sys.executable, "-c", code, "observe", "--output-dir"]
    plain = subprocess.run([*base, str(output), "--", *kubectl("apply", "-f", "-")], input=text,
                           capture_output=True, text=True, env=cluster.environment(), timeout=120)
    assert plain.returncode == 0, plain.stderr
    assert "piped created" in plain.stdout and "standard input was not read" in plain.stderr
    assert not output.exists(), "nothing identified, so nothing is collected"

    cluster.kubectl("-n", namespace, "delete", "deployment", "piped", "--wait=true")
    scope = [*base, str(output), "-n", namespace, "-l", f"{cluster.LABEL}=piped", "--",
             *kubectl("apply", "-f", "-")]
    with_scope = subprocess.run(scope, input=text.replace("from a pipe", "with scope") + "\n", capture_output=True,
                                text=True, env=cluster.environment(), timeout=120)
    assert with_scope.returncode == 0, with_scope.stderr
    found = cluster.Evidence(output)
    assert workloads(found)["piped"] == ("probable", "UserSelector"), attributed(found)
    assert "with scope" in found.text()


def test_unchanged_reapply_and_update(namespace, output):
    path = write(output.parent / "d.yaml", simple(namespace, "web", "version one"))
    cluster.kubectl("apply", "-f", path)
    cluster.kubectl("-n", namespace, "rollout", "status", "deployment/web")
    result = observe(output, kubectl("apply", "-f", path))
    assert result.returncode == 0 and "unchanged" in result.stdout, result.stderr
    found = cluster.Evidence(output)
    assert workloads(found)["web"] == ("probable", "Unchanged"), attributed(found)
    # written before this run, by a pod that was already there: not part of it
    assert "version one" not in found.text() and found.gaps("OutsideTimeWindow")

    write(output.parent / "d.yaml", simple(namespace, "web", "version two"))
    second = output.parent / "second"
    assert observe(second, kubectl("apply", "-f", path)).returncode == 0
    found = cluster.Evidence(second)
    assert workloads(found)["web"][0] == "matched", attributed(found)
    assert "version two" in found.text()


def test_statefulset_daemonset_job_and_pod(namespace, output):
    def body(kind, name, **spec):
        labels = {"name": name}
        pod = {"terminationGracePeriodSeconds": 1,
               "containers": [cluster.container("c", f"echo 'INFO from {name}'; sleep 3600")]}
        if kind == "Job":
            pod["restartPolicy"] = "Never"
        template = {"metadata": {"labels": labels}, "spec": pod}
        if kind != "Job":
            spec["selector"] = {"matchLabels": labels}
        return {"apiVersion": "batch/v1" if kind == "Job" else "apps/v1", "kind": kind,
                "metadata": {"name": name, "namespace": namespace}, "spec": {"template": template, **spec}}

    solo = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "solo", "namespace": namespace},
            "spec": {"terminationGracePeriodSeconds": 1,
                     "containers": [cluster.container("c", "echo 'INFO from solo'; sleep 3600")]}}
    path = write(output.parent / "all.yaml", body("StatefulSet", "sts", serviceName="sts"),
                 body("DaemonSet", "ds"), body("Job", "job"), solo)
    result = observe(output, kubectl("apply", "-f", path))
    assert result.returncode == 0, result.stderr
    found = cluster.Evidence(output)
    final = attributed(found)
    for kind, name in (("StatefulSet", "sts"), ("DaemonSet", "ds"), ("Job", "job"), ("Pod", "solo")):
        assert final[(kind, namespace, name)][0] == "matched", final
        assert f"INFO from {name}" in found.text(), found.logs.keys()


# ------------------------------------------------------------------ scope
def own_kubeconfig(folder, namespace):
    """The dev cluster under another context name, with a default namespace."""
    raw = json.loads(cluster.kubectl("config", "view", "--raw", "--minify", "--flatten", "-o", "json"))
    raw["contexts"][0].update(name="team")
    raw["contexts"][0]["context"]["namespace"] = namespace
    raw["current-context"] = "team"
    path = folder / "team.kubeconfig"
    path.write_text(json.dumps(raw))
    path.chmod(0o600)
    return str(path)


@pytest.mark.parametrize("how", ["environment", "flag"])
def test_default_context_and_namespace(namespace, output, how):
    config = own_kubeconfig(output.parent, namespace)
    body = simple(namespace, "web", "default namespace")
    del body["metadata"]["namespace"]
    path = write(output.parent / "d.yaml", body)
    if how == "environment":
        result = observe(output, ["kubectl", "apply", "-f", path], env={"KUBECONFIG": config})
    else:
        result = observe(output, ["kubectl", "--kubeconfig", config, "apply", "-f", path])
    assert result.returncode == 0, result.stderr
    found = cluster.Evidence(output)
    assert attributed(found)[("Deployment", namespace, "web")][0] == "matched"


def test_helm_environment_names_the_target(namespace, output):
    env = {"HELM_NAMESPACE": namespace, "HELM_KUBECONTEXT": cluster.CONTEXT}
    result = observe(output, [HELM3, "install", "app", SYNTH, "--wait", "--timeout", "90s"], env=env)
    assert result.returncode == 0, result.stderr
    assert attributed(cluster.Evidence(output))[("Deployment", namespace, "app-api")][0] == "matched"


def test_several_namespaces_and_a_conflicting_override(namespace, output):
    other = f"{namespace}-b"
    cluster.kubectl("create", "namespace", other)
    try:
        if cluster.READONLY:
            cluster.grant(other, namespace)
        path = write(output.parent / "d.yaml", simple(namespace, "a", "in a"), simple(other, "b", "in b"))
        result = observe(output, kubectl("apply", "-f", path))
        assert result.returncode == 0, result.stderr
        found = cluster.Evidence(output)
        final = attributed(found)
        assert final[("Deployment", namespace, "a")][0] == final[("Deployment", other, "b")][0] == "matched"
        assert "in a" in found.text() and "in b" in found.text()

        second = output.parent / "narrowed"
        assert observe(second, kubectl("apply", "-f", path), options=("-n", other)).returncode == 0
        assert {k[1] for k in attributed(cluster.Evidence(second))} == {other}

        third = output.parent / "conflict"
        result = observe(third, kubectl("apply", "-f", path), options=("-n", "kube-system"))
        assert result.returncode == 0 and "different cluster or namespace" in result.stderr and not third.exists()
    finally:
        cluster.kubectl("delete", "namespace", other, "--wait=false", check=False)


@pytest.mark.parametrize("context", [None, "other"], ids=["alone", "with-observer-context"])
def test_server_override_to_another_endpoint_observes_nothing(namespace, output, context):
    """The command's --server differs from what the kubeconfig would have OpsIQ read."""
    path = write(output.parent / "d.yaml", simple(namespace, "web", "x"))
    config = own_kubeconfig(output.parent, namespace)
    run = ["kubectl", "--kubeconfig", config, "apply", "-f", path, "--server", "https://127.0.0.1:1"]
    direct = subprocess.run(run, capture_output=True)
    result = observe(output, run, options=("--kube-context", "team") if context else ())
    assert result.returncode == direct.returncode != 0
    assert "nothing" in result.stderr and "observ" in result.stderr and not output.exists(), result.stderr


def test_server_override_to_the_same_endpoint_is_verified(namespace, output):
    path = write(output.parent / "d.yaml", simple(namespace, "web", "same endpoint"))
    server = json.loads(cluster.kubectl("config", "view", "--minify", "-o", "json"))["clusters"][0]["cluster"]["server"]
    result = observe(output, kubectl("apply", "-f", path, "--server", server))
    assert result.returncode == 0, result.stderr
    assert workloads(cluster.Evidence(output))["web"][0] == "matched"


def test_override_for_another_cluster_observes_nothing(namespace, output):
    path = write(output.parent / "d.yaml", simple(namespace, "web", "x"))
    config = json.loads(Path(own_kubeconfig(output.parent, namespace)).read_text())
    config["clusters"][0]["cluster"]["server"] = "https://127.0.0.1:1"
    other = output.parent / "other.kubeconfig"
    other.write_text(json.dumps(config))
    result = observe(output, kubectl("apply", "-f", path), options=("--kubeconfig", str(other)))
    assert result.returncode == 0 and "different cluster or namespace" in result.stderr and not output.exists()


# ------------------------------------------------------------------ passthrough, outcome, facts
@pytest.mark.parametrize(("run", "code", "note"), [
    (["sh", "-c", "exit 7"], 7, "not a supported deployment command"),
    ([HELM3, "version", "--short"], 0, "not a supported deployment command"),
    (["kubectl", "apply", "-f", "/nonexistent", "--dry-run=client"], 1, "changes nothing"),
])
def test_unsupported_commands_run_unchanged(output, run, code, note):
    result = observe(output, run)
    assert result.returncode == code, result.stderr
    assert note in result.stderr and not output.exists()


def test_failure_of_the_command_is_preserved(namespace, output):
    good = write(output.parent / "d.yaml", simple(namespace, "web", "x"))
    bad = write(output.parent / "bad.yaml", {"apiVersion": "apps/v1", "kind": "Deployment",
                                              "metadata": {"name": "Bad_Name", "namespace": namespace},
                                              "spec": {"selector": {}, "template": {"spec": {"containers": []}}}})
    direct = subprocess.run(kubectl("apply", "-f", good, "-f", bad, "--dry-run=server"), capture_output=True)
    result = observe(output, kubectl("apply", "-f", good, "-f", bad))
    assert result.returncode == direct.returncode == 1, result.stderr


def test_facts_only_reads_no_logs_and_keeps_no_text(namespace, output):
    from .test_capture import log_requests

    canary = "FAKE-canary-facts-77"
    body = simple(namespace, "web", canary)
    body["spec"]["template"]["spec"]["containers"][0]["env"] = [{"name": "K", "value": "FAKE-canary-env-78"}]
    path = write(output.parent / "d.yaml", body)
    before = log_requests()
    result = observe(output, kubectl("apply", "-f", path), options=("--facts-only",))
    assert result.returncode == 0, result.stderr
    assert log_requests() == before
    found = cluster.Evidence(output)
    assert workloads(found)["web"][0] == "matched" and not found.logs
    evidence_without_canary(found, result, canary)
    evidence_without_canary(found, result, "FAKE-canary-env-78")


# ------------------------------------------------------------------ concurrency
def together(*jobs):
    with ThreadPoolExecutor(len(jobs)) as pool:
        return [f.result() for f in [pool.submit(*job) for job in jobs]]


def release(namespace, name, note):
    return helm(namespace, "upgrade", "--install", name, SYNTH, "--set", f"revisionNote={note}", "--wait",
                "--timeout", "120s")


def test_two_releases_never_cross(namespace, output):
    crossed = 0
    for i in range(REPEATS):
        outs = [output.parent / f"{i}-{n}" for n in ("alpha", "beta")]
        results = together(*[(observe, out, release(namespace, name, f"r{i}"))
                             for out, name in zip(outs, ("alpha", "beta"), strict=True)])
        for out, result, name, other in zip(outs, results, ("alpha", "beta"), ("beta", "alpha"), strict=True):
            assert result.returncode == 0, result.stderr
            found = cluster.Evidence(out)
            assert workloads(found)[f"{name}-api"][0] == "matched", (i, attributed(found))
            names = pods_logged(found) | {r["resource"]["name"] for r in found.of("ResourceChange")}
            assert pods_logged(found), (i, "no logs")
            crossed += sum(n.startswith(other) for n in names)
    print(f"\n{REPEATS} repetitions, cross-attributed resources: {crossed}")
    assert crossed == 0


@pytest.mark.parametrize("tool", ["helm", "kubectl"])
def test_same_release_with_differing_templates(namespace, output, tool):
    subprocess.run(release(namespace, "app", "base"), check=True, capture_output=True)
    tally = {}
    for i in range(REPEATS):
        outs = [output.parent / f"{i}-{side}" for side in "ab"]
        if tool == "helm":
            runs = [release(namespace, "app", f"{side}{i}") for side in "ab"]
        else:
            runs = [kubectl("apply", "-f", write(output.parent / f"{side}.yaml",
                                                 simple(namespace, "web", f"{side}{i}"))) for side in "ab"]
        results = together(*[(observe, out, run) for out, run in zip(outs, runs, strict=True)])
        name = "app-api" if tool == "helm" else "web"
        final = json.loads(cluster.kubectl("-n", namespace, "get", "deployment", name, "-o", "json"))
        final = json.dumps(final["spec"]["template"])
        for side, out, result in zip("ab", outs, results, strict=True):
            won = result.returncode == 0 and f"{side}{i}" in final
            verdict = workloads(cluster.Evidence(out)).get(name, ("unattributed", ""))[0]
            tally[(won, verdict)] = tally.get((won, verdict), 0) + 1
    print(f"\n{tool}: (run's template won, verdict) -> count: {tally}")
    assert not tally.get((False, "matched")), tally


def causes(found):
    """Causal answer for each Deployment."""
    return {r["resource"]["name"]: r["causal"] for r in found.of("Attribution")
            if r["resource"]["kind"] == "Deployment"}


def test_identical_templates_never_claim_a_failed_run_as_the_owner(namespace, output):
    """The change cannot be told apart; a run that failed must at least say it is unsure."""
    subprocess.run(release(namespace, "app", "base"), check=True, capture_output=True)
    tally = {}
    for i in range(REPEATS):
        outs = [output.parent / f"{i}-{side}" for side in "ab"]
        results = together(*[(observe, out, release(namespace, "app", f"same{i}")) for out in outs])
        for out, result in zip(outs, results, strict=True):
            found = cluster.Evidence(out)
            key = (result.returncode, workloads(found)["app-api"][0], causes(found)["app-api"])
            tally[key] = tally.get(key, 0) + 1
            assert pods_logged(found) and all(p.startswith("app-") for p in pods_logged(found))
    print(f"\nidentical templates, (exit code, confidence, causal) -> count: {tally}")
    failed = [key for key in tally if key[0] != 0]
    assert failed, "no run failed, so nothing was tested"
    assert not [k for k in failed if k[1] == "matched" or k[2] != "ambiguous"], tally


def test_unrelated_workload_logs_stay_out(namespace, output):
    canary = "FAKE-canary-neighbour-96"
    cluster.apply(simple(namespace, "neighbour", canary))
    cluster.kubectl("-n", namespace, "rollout", "status", "deployment/neighbour")
    result = observe(output, release(namespace, "app", "v1"))
    assert result.returncode == 0, result.stderr
    found = cluster.Evidence(output)
    assert pods_logged(found) and all(p.startswith("app-") for p in pods_logged(found))
    assert "neighbour" not in json.dumps(found.records)
    evidence_without_canary(found, result, canary)
