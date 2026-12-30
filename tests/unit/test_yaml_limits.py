"""SR-004: YAML is measured before it is built, on every path that reads it."""

import asyncio
import json
import time
import tracemalloc

import pytest
import yaml

from opsiq.adapters.detect import parse
from opsiq.adapters.manifests import ManifestError, kustomization_is_local, load_files, parse_documents
from opsiq.k8s.client import Api
from opsiq.k8s.errors import ApiError
from opsiq.observer.target import TargetError, resolve
from opsiq.security import yamlsafe


def bomb(levels=9, width=9):
    lines = ["a0: &a0 " + json.dumps(["CANARYyaml"] * width)]
    lines += [f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * width)}]" for i in range(1, levels)]
    return "\n".join(lines) + "\n"


HOSTILE = {
    "aliases": bomb(),
    "cycle": "a: &a [*a]\n",
    "mapping cycle": "a: &a {b: {c: *a}}\n",
    "merge": "a: &a {k: v}\nb: {<<: [" + ", ".join(["*a"] * 200) + "]}\n",
    "one large anchor": "a: &a '" + "x" * 100_000 + "'\nb: [*a, *a, *a]\n",
    "depth": "a: " + "[" * 500 + "]" * 500 + "\n",
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_documents_are_refused_quickly_and_without_their_text(name):
    tracemalloc.start()
    began = time.perf_counter()
    with pytest.raises(yamlsafe.UnsafeYaml) as refused:
        yamlsafe.load_all(HOSTILE[name])
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert time.perf_counter() - began < 1 and peak < 20_000_000
    assert str(refused.value) == "yaml_too_complex" and refused.value.__context__ is None


def test_nesting_beyond_what_the_parser_accepts_is_refused_too():
    with pytest.raises(ManifestError):
        parse_documents("a: " + "[" * 100_000 + "]" * 100_000, "qa")


def test_ordinary_anchors_and_merges_still_load():
    text = "base: &b {image: i, env: [{name: A}]}\none: {<<: *b}\ntwo: *b\n---\nlist: [&x 1, *x]\n"
    assert yamlsafe.load_all(text) == list(yaml.safe_load_all(text))


def nested(levels, inner):
    return "[" * levels + inner + "]" * levels


@pytest.mark.parametrize("text", [
    f"a: &a {nested(80, '')}\nb: {nested(80, '*a')}\n",  # 80 written, 160 followed
    f"a: &a {nested(40, '')}\nb: &b {nested(40, '*a')}\nc: {nested(40, '*b')}\n",  # through two references
    f"a: &a {{k: {nested(60, '')}}}\nb: {nested(50, '{<<: *a}')}\n",  # through a merge
])
def test_depth_is_counted_as_if_aliases_were_written_out(text):
    with pytest.raises(yamlsafe.UnsafeYaml):
        yamlsafe.check(text)


def test_depth_at_the_limit_is_accepted_and_one_more_is_not():
    for extra, refused in ((0, False), (1, True)):
        # the document mapping, then 49 + 50 (+ extra) sequences
        text = f"a: &a {nested(50, '')}\nb: {nested(49 + extra, '*a')}\n"
        if refused:
            with pytest.raises(yamlsafe.UnsafeYaml):
                yamlsafe.check(text)
        else:
            yamlsafe.check(text)


def test_an_anchor_does_not_carry_into_the_next_document():
    with pytest.raises(yamlsafe.UnsafeYaml):
        yamlsafe.check("a: &a 1\n---\nb: *a\n")


def workload(args):
    return ("apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec:\n  template:\n    spec:\n"
            f"      containers:\n      - {{name: c, image: i, args: {args}}}\n")


def test_manifests_and_rendered_templates(tmp_path):
    text = bomb() + workload("*a8")
    with pytest.raises(ManifestError) as refused:
        parse_documents(text, "qa")
    assert refused.value.code == "manifests_too_complex" and "CANARY" not in str(refused.value)
    (tmp_path / "bad.yaml").write_text(text)
    (tmp_path / "good.yaml").write_text(workload("[x]"))
    texts, problems = load_files([str(tmp_path)], False, None)
    assert len(texts) == 2 and not problems  # reading is fine; parsing refuses


def test_kustomization_files(tmp_path):
    (tmp_path / "kustomization.yaml").write_text(bomb())
    with pytest.raises(ManifestError) as refused:
        kustomization_is_local(str(tmp_path))
    assert refused.value.code == "manifests_too_complex"


def kubeconfig(tmp_path, extra=""):
    path = tmp_path / "kubeconfig"
    path.write_text("apiVersion: v1\nkind: Config\ncurrent-context: c\nclusters:\n- name: c\n  cluster: "
                    "{server: 'https://127.0.0.1:1'}\nusers:\n- name: u\n  user: {token: t}\ncontexts:\n"
                    "- name: c\n  context: {cluster: c, user: u}\n" + extra)
    return str(path)


@pytest.mark.parametrize("hostile", [bomb(), "x: &x [*x]\n"])
def test_kubeconfig_for_target_resolution_and_for_the_client_library(tmp_path, hostile):
    path = kubeconfig(tmp_path, hostile)
    command = parse(("kubectl", "--kubeconfig", path, "apply", "-f", "x.yaml"), {})
    with pytest.raises(TargetError) as refused:
        resolve(command, None, None)
    assert refused.value.code == "target_unresolved"

    async def connect():
        api = Api(path, None)
        try:
            await api.connect()
        finally:
            await api.close()

    with pytest.raises(ApiError):
        asyncio.run(connect())


def test_an_ordinary_kubeconfig_is_accepted(tmp_path):
    command = parse(("kubectl", "--kubeconfig", kubeconfig(tmp_path), "apply", "-f", "x.yaml"), {})
    assert resolve(command, None, None).namespace == "default"


def test_templates_too_large_to_serialise_are_refused():
    from opsiq.attribution.templates import template_fingerprint

    huge = {"spec": {"containers": [{"name": "c", "args": ["x" * 1_000_000] * 5}]}}
    with pytest.raises(ValueError, match="too large"):
        template_fingerprint(huge)
