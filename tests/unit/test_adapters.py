"""Argument tables for Helm 3, Helm 4 and kubectl, manifest reading and target resolution."""

import json
import os

import pytest

from opsiq.adapters.detect import Unsupported, parse, target_hints
from opsiq.adapters.manifests import kustomization_is_local, load_files, parse_documents
from opsiq.observer.target import TargetError, resolve
from opsiq.runner.run import _stdin_manifest


@pytest.fixture(autouse=True)
def charts(tmp_path_factory, monkeypatch):
    """A local chart, so that rendering is possible; anything else counts as remote."""
    work = tmp_path_factory.mktemp("charts")
    for name in ("c", "chart"):
        (work / name).mkdir()
        (work / name / "Chart.yaml").write_text("name: x")
    monkeypatch.chdir(work)


def helm(line, env=None):
    return parse(tuple(line.split()), env or {})


@pytest.mark.parametrize(("line", "verb", "release", "chart", "namespace", "rollback"), [
    ("helm install app ./chart", "install", "app", "./chart", None, False),
    ("/opt/homebrew/bin/helm install app ./chart -n qa", "install", "app", "./chart", "qa", False),
    ("helm3 upgrade app ./chart --namespace=qa --atomic --timeout 5m", "upgrade", "app", "./chart", "qa", True),
    ("helm upgrade --install app ./chart --namespace qa --atomic", "upgrade", "app", "./chart", "qa", True),
    ("helm upgrade -i app repo/chart --version 1.2.3 -nqa", "upgrade", "app", "repo/chart", "qa", False),
    ("helm4 upgrade --install app oci://r/c --rollback-on-failure --wait=watcher", "upgrade", "app",
     "oci://r/c", None, True),
    ("helm4 install --rollback-on-failure --create-namespace app ./c -f values.yaml --set a=1", "install",
     "app", "./c", None, True),
    ("helm -n qa --debug upgrade app ./c --atomic=false --wait", "upgrade", "app", "./c", "qa", False),
    ("helm upgrade app ./c --dry-run=none", "upgrade", "app", "./c", None, False),
])
def test_helm_forms(line, verb, release, chart, namespace, rollback):
    found = helm(line)
    assert (found.tool, found.verb, found.release, found.chart, found.namespace, found.rollback) == (
        "helm", verb, release, chart, namespace, rollback)
    assert found.executable == line.split()[0] and found.server is None


def test_helm_flags_and_environment_choose_the_target():
    env = {"HELM_NAMESPACE": "from-env", "HELM_KUBECONTEXT": "env-context"}
    found = helm("helm upgrade app ./c", env)
    assert (found.namespace, found.context) == ("from-env", "env-context")
    found = helm("helm upgrade app ./c -n flag --kube-context other --kubeconfig /k", env)
    assert (found.namespace, found.context, found.kubeconfig) == ("flag", "other", "/k")
    assert helm("helm upgrade app ./c --kube-apiserver https://x").server == "https://x"
    assert helm("helm upgrade app ./c", {"HELM_KUBEAPISERVER": "https://x"}).server == "https://x"
    assert helm("helm upgrade app ./c --kube-tls-server-name n").unverifiable_target
    assert helm("helm upgrade app ./c --kube-token t").identity_override
    assert helm("helm upgrade app ./c", {"HELM_KUBETOKEN": "t"}).identity_override


@pytest.mark.parametrize(("line", "code"), [
    ("helm rollback app", "unsupported_command"),
    ("helm uninstall app", "unsupported_command"),
    ("helm list", "unsupported_command"),
    ("kubectl delete -f x.yaml", "unsupported_command"),
    ("kubectl apply view-last-applied -f x.yaml", "unsupported_command"),
    ("sh -c helm", "unsupported_command"),
    ("./deploy.sh", "unsupported_command"),
    ("myhelm upgrade app ./c", "unsupported_command"),
    ("helm upgrade app ./c --dry-run", "not_a_deployment"),
    ("helm upgrade app ./c --dry-run=server", "not_a_deployment"),
    ("helm upgrade app ./c --help", "not_a_deployment"),
    ("kubectl apply -f x.yaml --dry-run=client", "not_a_deployment"),
    ("helm install ./c --generate-name", "generated_name"),
    ("helm upgrade app ./c --no-such-flag value", "unsupported_arguments"),
    ("helm upgrade app", "unsupported_arguments"),
    ("helm upgrade app ./c extra", "unsupported_arguments"),
    ("kubectl apply", "unsupported_arguments"),
    ("kubectl apply -f a -k b", "unsupported_arguments"),
])
def test_not_supported_says_why(line, code):
    with pytest.raises(Unsupported) as caught:
        helm(line)
    assert caught.value.code == code


def test_preflight_is_given_rendering_flags_only_and_skipped_when_unsafe(tmp_path):
    values = tmp_path / "v.yaml"
    values.write_text("a: 1")
    found = helm(f"helm upgrade -i app ./c -f {values} --set a=2 --atomic --wait --timeout 1m -n qa")
    assert found.preflight_args == (f"--values={values}", "--set=a=2") and found.preflight_skip is None
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for line, reason in [
        ("helm upgrade app ./c --post-renderer ./r", "post_renderer"),
        ("helm upgrade app ./c --dependency-update", "dependency_update"),
        ("helm upgrade app ./c -f -", "values_not_rereadable"),
        ("helm upgrade app ./c -f /dev/fd/3", "values_not_rereadable"),
        (f"helm upgrade app ./c -f {fifo}", "values_not_rereadable"),
        (f"helm upgrade app ./c --set-file k={fifo}", "values_not_rereadable"),
    ]:
        assert helm(line).preflight_skip == reason, line


@pytest.mark.parametrize(("line", "reliable"), [
    ("helm install app ./c", True),
    ("helm upgrade app ./c --set a=1", True),
    ("helm upgrade app ./c --reset-values", True),
    ("helm upgrade app ./c", False),
    ("helm upgrade app ./c --reuse-values --set a=1", False),
    ("helm upgrade app ./c --reset-then-reuse-values", False),
])
def test_templates_are_compared_only_when_values_are_known(line, reliable):
    assert helm(line).templates_reliable is reliable


@pytest.mark.parametrize(("line", "files", "kustomize", "recursive", "namespace"), [
    ("kubectl apply -f a.yaml", ("a.yaml",), None, False, None),
    ("/usr/local/bin/kubectl apply -f a.yaml -f b.yaml,c.yaml -n qa", ("a.yaml", "b.yaml", "c.yaml"), None,
     False, "qa"),
    ("kubectl -n qa apply --filename=dir -R", ("dir",), None, True, "qa"),
    ("kubectl apply -Rf dir --server-side --field-manager ci", ("dir",), None, True, None),
    ("kubectl apply -k overlays/qa --namespace=qa --wait --timeout=1m", (), "overlays/qa", False, "qa"),
    ("kubectl --context dev --kubeconfig=/k apply -f - -o yaml", ("-",), None, False, None),
])
def test_kubectl_forms(line, files, kustomize, recursive, namespace):
    found = helm(line)
    assert (found.files, found.kustomize, found.recursive, found.namespace) == (files, kustomize, recursive, namespace)


def test_kubectl_overrides():
    found = helm("kubectl --context dev --kubeconfig /k apply -f a -l app=x")
    assert (found.context, found.kubeconfig, found.selector) == ("dev", "/k", "app=x")
    assert helm("kubectl -s https://x apply -f a").server == "https://x"
    assert helm("kubectl --cluster c apply -f a").cluster == "c"
    assert helm("kubectl apply -f a --as admin").identity_override


def manifest(kind="Deployment", name="web", namespace=None, image="busybox"):
    meta = {"name": name, **({"namespace": namespace} if namespace else {})}
    spec = {"containers": [{"name": "c", "image": image}]}
    body = {"kind": kind, "metadata": meta}
    body.update({"spec": spec} if kind == "Pod" else {"spec": {"template": {"spec": spec}}})
    return json.dumps(body)


def test_manifests_yield_workload_identities_only():
    text = "\n---\n".join([
        manifest(), manifest("Pod", "solo", "other"),
        '{"kind":"Secret","metadata":{"name":"s"},"stringData":{"k":"FAKE"}}',
        '{"kind":"List","items":[' + manifest("Job", "j") + "]}",
    ])
    found = parse_documents(text, "qa")
    assert [(e.kind, e.namespace, e.name) for e in found] == [
        ("Deployment", "qa", "web"), ("Pod", "other", "solo"), ("Job", "qa", "j")]
    assert "FAKE" not in repr(found)


def test_files_directories_and_what_cannot_be_read(tmp_path):
    (tmp_path / "a.yaml").write_text(manifest(name="a"))
    (tmp_path / "note.txt").write_text("ignored")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.yml").write_text(manifest(name="b"))
    assert len(load_files([str(tmp_path)], False, None)[0]) == 1
    assert len(load_files([str(tmp_path)], True, None)[0]) == 2
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    texts, problems = load_files(["-", "https://example.invalid/x.yaml", str(fifo), "/nowhere"], False, None)
    assert texts == []
    assert problems == ["stdin_not_inspectable", "url_manifest", "manifests_not_rereadable", "manifests_unreadable"]
    assert load_files(["-"], False, "x") == (["x"], [])


def test_stdin_is_copied_from_a_file_without_moving_it_and_a_pipe_is_left_alone(tmp_path):
    source = tmp_path / "m.yaml"
    source.write_text("skipped\nkind: Pod\n")
    saved = os.dup(0)
    try:
        fd = os.open(source, os.O_RDONLY)
        os.dup2(fd, 0)
        os.lseek(0, 8, os.SEEK_SET)
        assert _stdin_manifest(["kubectl", "apply", "-f", "-"]) == "kind: Pod\n"
        assert os.lseek(0, 0, os.SEEK_CUR) == 8
        assert _stdin_manifest(["kubectl", "apply", "-f", str(source)]) is None
        assert _stdin_manifest(["cat"]) is None
        os.close(fd)

        read, write = os.pipe()
        os.write(write, b"data")
        os.close(write)
        os.dup2(read, 0)
        assert _stdin_manifest(["kubectl", "apply", "-f", "-"]) is None
        assert os.read(0, 10) == b"data"
        os.close(read)
    finally:
        os.dup2(saved, 0)
        os.close(saved)


def kubeconfig(path, current="a", **namespaces):
    contexts = [{"name": n, "context": {"cluster": n, **({"namespace": ns} if ns else {})}}
                for n, ns in namespaces.items()]
    clusters = [{"name": n, "cluster": {"server": f"https://{n}.invalid"}} for n in namespaces]
    path.write_text(json.dumps({"current-context": current, "contexts": contexts, "clusters": clusters}))
    return str(path)


def test_target_follows_the_command_then_its_context(tmp_path, monkeypatch):
    first = kubeconfig(tmp_path / "one", a="team-a", b="")
    monkeypatch.setenv("KUBECONFIG", first)
    assert resolve(helm("helm install x ./c"), None, None).namespace == "team-a"
    assert resolve(helm("helm install x ./c -n qa"), None, None).namespace == "qa"
    found = resolve(helm("helm install x ./c --kube-context b"), None, None)
    assert (found.context, found.namespace, found.notes) == ("b", "default", ())
    second = kubeconfig(tmp_path / "two", current="z", z="zed")
    monkeypatch.setenv("KUBECONFIG", os.pathsep.join([second, first]))
    assert resolve(helm("kubectl apply -f a"), None, None).context == "z"
    assert resolve(helm(f"kubectl apply -f a --kubeconfig {first}"), None, None).namespace == "team-a"


def test_observer_override_must_name_the_same_cluster(tmp_path, monkeypatch):
    mine = kubeconfig(tmp_path / "one", a="team-a", b="")
    other = kubeconfig(tmp_path / "other", current="b", b="")
    monkeypatch.setenv("KUBECONFIG", mine)
    assert resolve(helm("helm install x ./c"), mine, None).namespace == "team-a"
    for override in [(None, "b"), (other, None)]:
        with pytest.raises(TargetError, match="target_conflict"):
            resolve(helm("helm install x ./c"), *override)
    assert resolve(helm("kubectl apply -f a --token t"), None, None).notes == ("identity_from_kubeconfig",)
    with pytest.raises(TargetError, match="target_unresolved"):
        resolve(helm("helm install x ./c --kube-context missing"), None, None)


@pytest.mark.parametrize("line", [
    "helm install x ./c --kube-apiserver https://elsewhere.invalid",
    "kubectl apply -f a --server https://elsewhere.invalid",
    "kubectl apply -f a -shttps://elsewhere.invalid",
    "kubectl apply -f a --cluster b",
])
def test_endpoint_override_blocks_observation_even_with_an_explicit_context(tmp_path, monkeypatch, line):
    mine = kubeconfig(tmp_path / "one", a="team-a", b="")
    monkeypatch.setenv("KUBECONFIG", mine)
    with pytest.raises(TargetError, match="target_override"):
        resolve(helm(line), None, None)
    for override in [(None, "a"), (mine, None)]:  # a context that differs is never accepted
        with pytest.raises(TargetError, match="target_conflict"):
            resolve(helm(line), *override)


@pytest.mark.parametrize("line", [
    "kubectl apply -f a --server https://A.invalid:443/",
    "kubectl apply -f a --server a.invalid",
    "kubectl apply -f a --cluster a",
    "helm install x ./c --kube-apiserver https://a.invalid",
    "kubectl apply -f a --insecure-skip-tls-verify",
])
def test_override_naming_the_same_endpoint_is_verified(tmp_path, monkeypatch, line):
    monkeypatch.setenv("KUBECONFIG", kubeconfig(tmp_path / "one", a="team-a", b=""))
    assert resolve(helm(line), None, None).context == "a"
    assert resolve(helm(line), None, "a").context == "a"


def test_endpoint_that_cannot_be_verified(tmp_path, monkeypatch):
    mine = kubeconfig(tmp_path / "one", a="team-a")
    monkeypatch.setenv("KUBECONFIG", mine)
    for line in ("kubectl apply -f a --tls-server-name other", "helm install x ./c --kube-tls-server-name o"):
        with pytest.raises(TargetError, match="target_override"):
            resolve(helm(line), mine, "a")


def test_unsupported_commands_still_reveal_where_they_point():
    hints = target_hints(("helm", "rollback", "x", "--kube-context=prod"), {})
    assert hints and (hints.context, hints.server) == ("prod", None)
    assert target_hints(("kubectl", "delete", "-shttps://x", "--", "--context", "no"), {}).server == "https://x"
    assert target_hints(("helm", "test", "x"), {"HELM_KUBEAPISERVER": "https://y"}).server == "https://y"
    assert target_hints(("sh", "-c", "kubectl"), {}) is None


@pytest.mark.parametrize("flags", [
    "--set db.password=FAKE1", "--set-string=auth.apiToken=FAKE2", '--set-json=a={"clientSecret":"FAKE3"}',
    "--set x=https://user:FAKE4@host/", "--set image.tag=1,secretKey=FAKE5", "--set-literal connectionString=FAKE6",
])
def test_sensitive_set_values_are_never_repeated(flags):
    found = helm(f"helm upgrade -i app ./c {flags}")
    assert found.preflight_skip == "sensitive_values"


@pytest.mark.parametrize("flags", [
    "--set mode=dbauth", "--set image.tag=auth-v2,replicas=2", "--set host=https://auth.invalid:443/token",
])
def test_ordinary_values_that_mention_a_sensitive_word_still_render(flags):
    assert helm(f"helm upgrade -i app ./c {flags}").preflight_skip is None


def test_credentials_are_never_passed_to_the_renderer():
    flags = "--username u --password=FAKE --ca-file /a --cert-file /b --key-file /c --pass-credentials"
    for chart in ("./c", "repo/chart"):
        found = helm(f"helm upgrade -i app {chart} {flags} --set image.tag=1 --registry-config /r")
        assert found.credentials and not any("FAKE" in a or "file" in a for a in found.preflight_args)
    assert helm("helm upgrade -i app ./c --kube-token FAKE --set a=1").preflight_args == ("--set=a=1",)


@pytest.mark.parametrize(("line", "remote"), [
    ("helm install a ./c", False),
    ("helm install a ./c --version 1", False),
    ("helm install a repo/chart", True),
    ("helm install a oci://r/c", True),
    ("helm install a https://x/c.tgz", True),
    ("helm install a c --repo https://x", True),
    ("helm install a ./c -f https://x/v.yaml", True),
])
def test_only_local_sources_are_rendered_by_default(line, remote):
    assert helm(line).remote is remote


def test_url_with_login_counts_as_credentials():
    assert helm("helm install a https://u:FAKE@x/c.tgz").credentials
    assert helm("helm install a c --repo https://u:FAKE@x").credentials


def test_kustomization_is_local_only_if_nothing_needs_fetching(tmp_path):
    def build(body):
        (tmp_path / "kustomization.yaml").write_text(json.dumps(body))
        return kustomization_is_local(str(tmp_path))

    (tmp_path / "d.yaml").write_text(manifest())
    (tmp_path / "base").mkdir()
    (tmp_path / "base" / "kustomization.yaml").write_text("resources: ['github.com/o/r//x']")
    assert build({"resources": ["d.yaml"], "commonAnnotations": {"docs": "https://x"}})
    for body in ({"resources": ["https://x/d.yaml"]}, {"resources": ["base"]}, {"bases": ["git@h:o/r"]},
                 {"helmCharts": [{"name": "x"}]}, {"components": ["missing"]}):
        assert not build(body), body
    assert not kustomization_is_local("https://x//k")
