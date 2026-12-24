"""What is and is not attributed to a run, and the fingerprints used to tell."""

import copy

import pytest

from opsiq.adapters.manifests import Expected
from opsiq.attribution.engine import Engine, Intent
from opsiq.attribution.templates import containers_fingerprint, template_fingerprint
from opsiq.evidence import Attribution, Confidence, ResourceRef


def template(version="v1", **extra):
    return {"metadata": {"labels": {"app": "x"}},
            "spec": {"containers": [{"name": "c", "image": "busybox", "env": [{"name": "V", "value": version}],
                                     **extra}]}}


def expected(version="v1", name="web", kind="Deployment", namespace="qa", hook=False):
    body = template(version)
    return Expected(kind, namespace, name, template_fingerprint(body), containers_fingerprint(body["spec"]), hook)


def item(uid, name="web", version="v1", *, owner=None, release="app", generation=1, hook=False, labels=None):
    annotations = {}
    if release:
        annotations = {"meta.helm.sh/release-name": release, "meta.helm.sh/release-namespace": "qa"}
    if hook:
        annotations["helm.sh/hook"] = "pre-install"
    metadata = {"uid": uid, "name": name, "annotations": annotations, "generation": generation,
                "labels": labels or {}}
    if owner:
        metadata["ownerReferences"] = [{"controller": True, "kind": owner[0], "uid": owner[1]}]
    return {"metadata": metadata, "spec": {"template": template(version)}}


def pod(uid, owner, version="v1"):
    return {"metadata": {"uid": uid, "name": uid,
                         "ownerReferences": [{"controller": True, "kind": owner[0], "uid": owner[1]}]},
            "spec": template(version)["spec"]}


def helm(*objects, reliable=True):
    engine = Engine(Intent("helm", "app", "qa", templates_reliable=reliable))
    if objects:
        engine.intent.rendered(objects)
    return engine


def see(engine, kind, body, preexisting=False, namespace="qa"):
    return engine.observe(kind, namespace, body, preexisting)


def verdict(engine, uid):
    return engine.verdict(uid)[0]


def test_owner_chain_reaches_pods_whatever_order_they_are_seen_in():
    engine = helm(expected())
    see(engine, "Pod", pod("p", ("ReplicaSet", "rs")))
    assert engine.verdict("p") == (Confidence.UNATTRIBUTED, "OwnerUnknown")
    see(engine, "ReplicaSet", item("rs", "web-1", owner=("Deployment", "d"), release=None))
    see(engine, "Deployment", item("d"))
    assert engine.descendants("d") == ["rs", "p"]
    assert [verdict(engine, u) for u in ("d", "rs", "p")] == [Confidence.MATCHED] * 3


def test_names_labels_and_namespace_alone_attribute_nothing():
    engine = helm()
    see(engine, "Deployment", item("a", release=None, labels={"app.kubernetes.io/instance": "app"}))
    see(engine, "Deployment", item("b", "app", release="someone-else"))
    see(engine, "Pod", {"metadata": {"uid": "c", "name": "app"}, "spec": template()["spec"]})
    assert [verdict(engine, u) for u in "abc"] == [Confidence.UNATTRIBUTED] * 3
    kubectl = Engine(Intent("kubectl"))
    kubectl.intent.rendered([expected()])
    see(kubectl, "Deployment", item("other", "web-2", release=None))
    see(kubectl, "Deployment", item("elsewhere", release=None), namespace="prod")
    assert verdict(kubectl, "other") == verdict(kubectl, "elsewhere") == Confidence.UNATTRIBUTED


def test_release_metadata_is_probable_until_the_template_is_known():
    engine = helm()
    see(engine, "Deployment", item("d"), preexisting=True)
    assert engine.verdict("d") == (Confidence.PROBABLE, "ReleaseMetadata")
    engine.intent.rendered([expected("v2")])
    assert engine.verdict("d") == (Confidence.UNATTRIBUTED, "NotYetChanged")
    see(engine, "Deployment", item("d", version="v2", generation=2), preexisting=True)
    assert verdict(engine, "d") is Confidence.MATCHED


def test_update_of_an_existing_workload_is_matched_and_old_pods_are_left_out():
    engine = helm(expected("v2"))
    see(engine, "Deployment", item("d", version="v1"), preexisting=True)
    see(engine, "ReplicaSet", item("old", version="v1", owner=("Deployment", "d")), preexisting=True)
    see(engine, "Deployment", item("d", version="v2", generation=2), preexisting=True)
    see(engine, "ReplicaSet", item("new", version="v2", owner=("Deployment", "d")))
    assert verdict(engine, "d") is Confidence.MATCHED
    assert verdict(engine, "new") is Confidence.MATCHED
    assert engine.verdict("old") == (Confidence.UNATTRIBUTED, "PreviousRevision")
    see(engine, "Deployment", item("d", version="v1", generation=3), preexisting=True)  # rollback
    engine.command_failed = True
    assert verdict(engine, "d") is Confidence.MATCHED and verdict(engine, "new") is Confidence.MATCHED


@pytest.mark.parametrize(("failed", "wanted"), [(False, Confidence.PROBABLE), (True, Confidence.AMBIGUOUS)])
def test_unchanged_reapply(failed, wanted):
    engine = helm(expected())
    see(engine, "Deployment", item("d"), preexisting=True)
    engine.command_failed = failed
    assert verdict(engine, "d") is wanted


def test_another_runs_template_makes_the_workload_ambiguous():
    engine = helm(expected("mine"))
    see(engine, "Deployment", item("d", version="before"), preexisting=True)
    see(engine, "Deployment", item("d", version="theirs", generation=2), preexisting=True)
    assert engine.verdict("d") == (Confidence.AMBIGUOUS, "TemplateConflict")
    see(engine, "Deployment", item("d", version="mine", generation=3), preexisting=True)
    assert verdict(engine, "d") is Confidence.AMBIGUOUS  # once contradicted, never matched
    see(engine, "ReplicaSet", item("theirs", version="theirs", owner=("Deployment", "d")))
    assert verdict(engine, "theirs") is Confidence.AMBIGUOUS


def test_failed_command_that_changed_nothing_is_ambiguous():
    engine = helm(expected("mine"))
    see(engine, "Deployment", item("d", version="before"), preexisting=True)
    engine.command_failed = True
    assert engine.verdict("d") == (Confidence.AMBIGUOUS, "NoMatchingChange")


def test_identical_templates_cannot_be_told_apart():
    engines = [helm(expected()), helm(expected())]
    for engine in engines:
        see(engine, "Deployment", item("d"))
        assert verdict(engine, "d") is Confidence.MATCHED  # a documented limitation


def test_hooks_reused_values_and_selector_override():
    engine = helm(expected(name="migrate", kind="Job", hook=True))
    see(engine, "Job", item("j", "migrate", release=None, hook=True))
    assert verdict(engine, "j") is Confidence.MATCHED
    unknown = helm()
    see(unknown, "Job", item("j", "m", release=None, hook=True, labels={"app.kubernetes.io/instance": "app"}))
    assert unknown.verdict("j") == (Confidence.PROBABLE, "HookMetadata")

    reused = helm(expected("guess"), reliable=False)
    see(reused, "Deployment", item("d", version="actual"))
    assert verdict(reused, "d") is Confidence.PROBABLE

    chosen = Engine(Intent(by_selector=True))
    see(chosen, "Deployment", item("d", release=None))
    assert chosen.verdict("d") == (Confidence.PROBABLE, "UserSelector")


def test_fingerprint_ignores_server_defaults_and_sees_real_changes():
    base = template(resources={"limits": {"cpu": "1", "memory": "1Gi"}}, ports=[{"containerPort": 80}])
    served = copy.deepcopy(base)
    served["metadata"]["labels"]["pod-template-hash"] = "abc"
    served["metadata"]["creationTimestamp"] = None
    served["spec"] |= {"restartPolicy": "Always", "schedulerName": "default-scheduler"}
    served["spec"]["containers"][0] |= {
        "imagePullPolicy": "Always", "terminationMessagePath": "/x",
        "resources": {"limits": {"cpu": "1000m", "memory": "1024Mi"}},
        "ports": [{"containerPort": 80, "protocol": "TCP"}],
    }
    assert template_fingerprint(base) == template_fingerprint(served)
    for change in (template("v2"), template(args=["x"])):
        assert template_fingerprint(change) != template_fingerprint(template())


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


def live_pod(uid, *, ready=True, restarts=0, waiting=None, deleting=False, exit_code=None, version="v1"):
    body = pod(uid, ("ReplicaSet", "rs"), version)
    state = {"waiting": {"reason": waiting}} if waiting else {"running": {}}
    if exit_code is not None:
        state = {"terminated": {"exitCode": exit_code}}
    body["status"] = {"phase": "Running", "conditions": [{"type": "Ready", "status": str(ready)}],
                      "containerStatuses": [{"name": "c", "restartCount": restarts, "state": state}]}
    if deleting:
        body["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z"
    return body


def rollout(clock=None, **pod_state):
    """This run's update of an existing Deployment, with one new pod."""
    engine = Engine(Intent("helm", "app", "qa"), clock or Clock())
    engine.intent.rendered([expected("v2")])
    see(engine, "Deployment", item("d", version="v1"), preexisting=True)
    see(engine, "Deployment", item("d", version="v2", generation=2), preexisting=True)
    see(engine, "ReplicaSet", item("rs", version="v2", owner=("Deployment", "d")))
    see(engine, "Pod", live_pod("p", version="v2", **pod_state))
    return engine


def test_identity_revision_ownership_and_cause_are_separate_answers():
    found = rollout().assess("d")
    assert (found.identity, found.revision, found.confidence, found.causal) == (
        "Manifest", "Agrees", Confidence.MATCHED, None)


def test_failure_of_a_healthy_matching_workload_is_not_attributed_as_cause():
    """The concurrent identical-template case: the change is there, this run's failure is not."""
    engine = rollout()
    engine.command_failed = True
    for uid in ("d", "rs", "p"):
        found = engine.assess(uid)
        assert (found.revision, found.confidence, found.reason, found.causal) == (
            "Agrees", Confidence.PROBABLE, "FailureUncorroborated", Confidence.AMBIGUOUS), uid


@pytest.mark.parametrize("state", [
    {"waiting": "CrashLoopBackOff"}, {"waiting": "ImagePullBackOff"}, {"restarts": 1}, {"exit_code": 1},
])
def test_genuine_failure_evidence_keeps_ownership_and_is_only_a_possible_cause(state):
    engine = rollout(ready=False, **state)
    engine.command_failed = True
    found = engine.assess("d")
    assert (found.confidence, found.causal) == (Confidence.MATCHED, Confidence.PROBABLE)


def test_failure_evidence_survives_rollback_and_deletion_of_the_pod():
    engine = rollout(ready=False, restarts=2)
    see(engine, "Deployment", item("d", version="v1", generation=3), preexisting=True)
    engine.deleted("p")
    engine.command_failed = True
    found = engine.assess("d")
    assert (found.confidence, found.causal) == (Confidence.MATCHED, Confidence.PROBABLE)


def test_rollback_alone_shows_ownership_but_explains_nothing():
    engine = rollout()
    see(engine, "Deployment", item("d", version="v1", generation=3), preexisting=True)
    engine.command_failed = True
    found = engine.assess("d")
    assert (found.confidence, found.causal) == (Confidence.MATCHED, Confidence.AMBIGUOUS)


@pytest.mark.parametrize(("seconds", "causal"), [(2, Confidence.AMBIGUOUS), (30, Confidence.PROBABLE)])
def test_only_sustained_unreadiness_counts(seconds, causal):
    clock = Clock()
    engine = rollout(clock, ready=False)
    clock.now = seconds
    engine.command_failed = True
    assert engine.assess("d").causal is causal


def test_pods_being_deleted_and_old_pods_are_not_failure_evidence():
    engine = rollout(exit_code=137, deleting=True, ready=False)
    see(engine, "Pod", live_pod("old", restarts=5, ready=False, version="v2"), preexisting=True)
    engine.command_failed = True
    assert engine.assess("d").causal is Confidence.AMBIGUOUS


def test_cause_is_never_recorded_as_matched():
    ref = ResourceRef("Deployment", "qa", "web", "u")
    with pytest.raises(ValueError):
        Attribution(ref, Confidence.MATCHED, "X", "2026-01-01T00:00:00Z", "Manifest", "Agrees", Confidence.MATCHED)
