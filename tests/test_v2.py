"""VERA v2 components. Everything here is offline: the registry, the vulnerability index and the LLM are faked."""
import math
import pytest
from vera import candidates, locktime, graph_completion, pipeline, prioritizer, vuln
from vera.candidates import _parse_ts
from vera.evidence import registry
from vera.model import Component, SBOM
from vera.pipeline import VeraConfig
from vera.agent import proposals

DAY = 86400.0
TS = "2021-06-01T00:00:00Z"
LIB = [{"version": "1.0.0", "published": "2020-01-01T00:00:00Z"},
       {"version": "1.1.0", "published": "2020-06-01T00:00:00Z"},
       {"version": "1.2.0", "published": "2020-12-01T00:00:00Z"}]


def _windows(lo: str, hi: str, n: int):
    return [locktime.Evidence(_parse_ts(lo), _parse_ts(hi), "window") for _ in range(n)]


@pytest.fixture
def offline(monkeypatch):
    """No HTTP, no OSV index: anything not faked by a test resolves to 'unknown'."""
    monkeypatch.setattr(registry, "get", lambda *a, **k: None)
    monkeypatch.setattr(vuln, "vulns_for", lambda *a, **k: [])
    monkeypatch.setattr(prioritizer, "name_vuln_mass", lambda *a, **k: 0.0)
    return monkeypatch


# ------------------------------------------------------------------ lock time
def test_no_evidence_gives_back_the_exponential_prior():
    ts = _parse_ts(TS)
    p = locktime.infer(ts, [], mu_days=60)
    assert math.isclose(p.mass(ts - 60 * DAY, ts), 1 - math.exp(-1), rel_tol=1e-3)
    for model in ("shared", "population"):
        q = locktime.infer(ts, [locktime.Evidence(ts - 4000 * DAY, None, "floor")], mu_days=60, model=model)
        assert math.isclose(q.mass(ts - 60 * DAY, ts), p.mass(ts - 60 * DAY, ts), rel_tol=1e-6)   # uninformative evidence


def test_shared_model_follows_the_consistent_evidence_and_tolerates_outliers():
    ts = _parse_ts(TS)
    ev = _windows("2020-07-01T00:00:00Z", "2020-09-01T00:00:00Z", 8) + _windows("2021-05-01T00:00:00Z", "2021-05-20T00:00:00Z", 1)
    p = locktime.infer(ts, ev, mu_days=120, model="shared", eps=0.2)
    assert p.mass(_parse_ts("2020-07-01T00:00:00Z"), _parse_ts("2020-09-01T00:00:00Z")) > 0.99
    assert p.n_evidence == 9 and p.kinds["window"] == 9
    s = p.summary()
    assert 270 < s["median_days_before_ts"] < 340 and s["ci80_days_before_ts"][0] <= s["ci80_days_before_ts"][1]
    flat = locktime.infer(ts, ev, mu_days=120, model="shared", eps=1.0)      # eps = 1 ignores the evidence
    assert flat.mass(ts - 30 * DAY, ts) == pytest.approx(1 - math.exp(-30 / 120), rel=1e-3)


def test_population_model_keeps_several_lock_epochs_in_proportion():
    ts = _parse_ts(TS)
    old = (ts - 400 * DAY, ts - 390 * DAY)
    new = (ts - 20 * DAY, ts - 10 * DAY)
    ev = [locktime.Evidence(*old, "window") for _ in range(30)] + [locktime.Evidence(*new, "window") for _ in range(10)]
    p = locktime.infer(ts, ev, mu_days=120, model="population", em_iters=200)
    assert p.mass(*old) == pytest.approx(0.75, abs=0.05) and p.mass(*new) == pytest.approx(0.25, abs=0.05)
    assert sum(pt["prob"] for pt in p.curve()) == pytest.approx(1.0, abs=0.01)


def test_release_window_of_a_resolved_version():
    from vera.versions import comparator, is_prerelease
    vs = LIB + [{"version": "2.0.0", "published": "2020-08-01T00:00:00Z"}, {"version": "1.3.0-rc.1", "published": "2020-07-01T00:00:00Z"}]
    w = lambda v, x=vs: locktime.release_window(x, v, "npm", _parse_ts, comparator("npm"), is_prerelease)
    assert w("1.1.0") == (_parse_ts("2020-06-01T00:00:00Z"), _parse_ts("2020-12-01T00:00:00Z"))   # 2.0.0 and the rc do not close it
    assert w("1.2.0") == (_parse_ts("2020-12-01T00:00:00Z"), None)                                 # still the newest 1.x
    assert w("9.9.9") is None
    back = vs + [{"version": "1.0.1", "published": "2021-01-01T00:00:00Z"}]                        # back-port after 1.2.0
    assert w("1.0.1", back) is None
    zero = [{"version": "0.4.1", "published": "2020-01-01T00:00:00Z"}, {"version": "0.5.0", "published": "2020-02-01T00:00:00Z"},
            {"version": "0.4.2", "published": "2020-03-01T00:00:00Z"}]
    assert w("0.4.1", zero) == (_parse_ts("2020-01-01T00:00:00Z"), _parse_ts("2020-03-01T00:00:00Z"))   # 0.x line = minor
    # a parent that pins "~1.0.0" keeps the component at 1.0.x: 1.1.0 / 1.2.0 must not end its window
    from vera.versions import satisfies
    tilde = lambda u: satisfies(u, "~1.0.0", "npm")
    assert w("1.0.0") == (_parse_ts("2020-01-01T00:00:00Z"), _parse_ts("2020-06-01T00:00:00Z"))
    pinned = locktime.release_window(vs, "1.0.0", "npm", _parse_ts, comparator("npm"), is_prerelease, allowed=tilde)
    assert pinned == (_parse_ts("2020-01-01T00:00:00Z"), None)
    patched = locktime.release_window(back, "1.0.0", "npm", _parse_ts, comparator("npm"), is_prerelease, allowed=tilde)
    assert patched == (_parse_ts("2020-01-01T00:00:00Z"), _parse_ts("2021-01-01T00:00:00Z"))


def test_posterior_replaces_the_prior_in_the_temporal_model():
    ts = _parse_ts(TS)
    prior_only = candidates.temporal_distribution(LIB, "npm", ts, mu_days=30)
    assert max(prior_only, key=prior_only.get) == "1.2.0"
    post = locktime.infer(ts, _windows("2020-07-01T00:00:00Z", "2020-09-01T00:00:00Z", 6), mu_days=30, model="shared", eps=0.1)
    d = candidates.temporal_distribution(LIB, "npm", ts, mu_days=30, posterior=post)
    assert max(d, key=d.get) == "1.1.0" and d["1.1.0"] > 0.95
    # a package first published after the inferred lock time cannot follow it -> falls back to its own prior
    late = [{"version": "3.0.0", "published": "2021-03-01T00:00:00Z"}]
    assert candidates.temporal_distribution(late, "npm", ts, mu_days=30, posterior=post) == {"3.0.0": 1.0}


def test_generate_mixes_lock_time_and_prior(offline):
    offline.setattr(registry, "package_versions", lambda t, n, ns=None: LIB)
    ts = _parse_ts(TS)
    post = locktime.infer(ts, _windows("2020-07-01T00:00:00Z", "2020-09-01T00:00:00Z", 6), mu_days=30, model="shared", eps=0.1)
    full = candidates.generate("npm", "lib", None, ["^1.0.0"], TS, 30, posterior=post, lock_weight=1.0)
    half = candidates.generate("npm", "lib", None, ["^1.0.0"], TS, 30, posterior=post, lock_weight=0.5)
    v1 = candidates.generate("npm", "lib", None, ["^1.0.0"], TS, 30)
    assert full.mode == "1.1.0" and v1.mode == "1.2.0"
    assert half.dist["1.1.0"] == pytest.approx(0.5 * full.dist["1.1.0"] + 0.5 * v1.dist.get("1.1.0", 0), abs=1e-6)
    assert sum(half.dist.values()) == pytest.approx(1.0)


# ------------------------------------------------------------------ release train
def test_sibling_boost_is_soft_and_only_for_existing_versions(offline):
    offline.setattr(registry, "package_versions", lambda t, n, ns=None: LIB)
    base = candidates.generate("npm", "core", "@scope", [], TS, 30)
    assert base.mode == "1.2.0"
    assert base.dist["1.1.0"] < 0.01                                    # the temporal model alone: almost surely 1.2.0
    boosted = candidates.generate("npm", "core", "@scope", [], TS, 30, sibling_boost={"1.1.0": 0.9}, kappa=3000)
    assert boosted.mode == "1.1.0" and any("release train" in c for c in boosted.constraints)
    assert boosted.dist["1.2.0"] > 0.05                                 # soft: the temporal choice keeps some mass
    same = candidates.generate("npm", "core", "@scope", [], TS, 30, sibling_boost={"7.7.7": 0.9}, kappa=3000)
    assert same.dist == base.dist                                       # siblings at a version this package never had
    assert candidates.generate("npm", "core", "@scope", [], TS, 30, sibling_boost={"1.1.0": 0.9}, kappa=0).dist == base.dist
    weak = candidates.generate("npm", "core", "@scope", [], TS, 30, sibling_boost={"1.1.0": 0.5}, kappa=30)
    assert weak.mode == "1.2.0"                                         # weak evidence does not override the model


def test_sibling_index_counts_only_versions_that_came_with_the_sbom():
    s = SBOM(components=[Component(name="a", version="7.1.0", purl="pkg:npm/%40babel/a@7.1.0"),
                         Component(name="b", version="7.1.0", purl="pkg:npm/%40babel/b@7.1.0"),
                         Component(name="c", version="^7.0.0", purl="pkg:npm/%40babel/c"),
                         Component(name="lodash", version="4.17.21", purl="pkg:npm/lodash@4.17.21")])
    idx = pipeline._sibling_index(s)
    assert dict(idx) == {("npm", "@babel"): {"7.1.0": 2}}
    assert graph_completion.sibling_shares(idx, "npm", "@babel") == {"7.1.0": pytest.approx(2 / 3)}   # shrunk: only 2 siblings
    assert graph_completion.sibling_shares(idx, "npm", None) is None


# ------------------------------------------------------------------ npm dedupe
def test_npm_dedupe_reuses_a_copy_that_satisfies_a_looser_range(offline):
    vs = LIB + [{"version": "2.0.0", "published": "2021-01-01T00:00:00Z"}]
    offline.setattr(registry, "package_versions", lambda t, n, ns=None: vs)
    graph = {"nodes": [{"versionKey": {"name": "app", "version": "1.0.0"}}, {"versionKey": {"name": "x", "version": "1.0.0"}},
                       {"versionKey": {"name": "dep", "version": "2.0.0"}}],
             "edges": [{"fromNode": 0, "toNode": 2, "requirement": "*"}, {"fromNode": 1, "toNode": 2, "requirement": "^1.0.0"}]}
    offline.setattr(registry, "resolved_dependencies", lambda *a, **k: graph)
    direct = [("npm", "app", None, "1.0.0")]
    v1 = graph_completion.complete(direct, TS, mu_days=10)
    assert sorted(r["cands"].mode for r in v1 if r["name"] == "dep") == ["1.2.0", "2.0.0"]      # one copy per requirement
    v2 = graph_completion.complete(direct, TS, mu_days=10, dedupe=True)
    assert [r["cands"].mode for r in v2 if r["name"] == "dep"] == ["1.2.0"]                      # '*' is satisfied by 1.2.0


# ------------------------------------------------------------------ closure
def test_closure_recovers_dropped_components_to_a_fixed_point(offline):
    reqs = {("a", "1.0.0"): [("b", "^1.0.0"), ("kept", "*")], ("b", "1.2.0"): [("c", ">=1.0.0 <1.2.0"), ("a", "^1.0.0")], ("c", "1.1.0"): []}
    offline.setattr(registry, "direct_requirements", lambda pt, nm, ver, ns=None, markers="universal", optional=True: reqs.get((nm, ver), []))
    offline.setattr(registry, "package_versions", lambda t, n, ns=None: LIB)
    nodes = [("npm", "a", None, "1.0.0"), ("npm", "kept", None, "5.0.0")]
    rec = graph_completion.closure(nodes, TS, mu_days=10)
    assert [(r["name"], r["cands"].mode, r["round"], r["via"]) for r in rec] == [("b", "1.2.0", 0, "a"), ("c", "1.1.0", 1, "b")]
    assert graph_completion.closure(nodes, TS, mu_days=10, max_rounds=1)[-1]["name"] == "b"
    assert graph_completion.closure(nodes, TS, mu_days=10, ecosystems=("pypi",)) == []


def test_pypi_markers_decide_what_the_closure_follows(offline):
    meta = {"info": {"requires_dist": ["urllib3<3,>=1.21", "colorama; sys_platform == 'win32'", "futures; python_version < '3'",
                                       "PySocks>=1.5; extra == 'socks'", "Idna_Ssl ; python_version >= '3.9'"]}}
    offline.setattr(registry, "get", lambda url, **k: meta)
    names = lambda mode: [n for n, _ in registry.direct_requirements("pypi", "requests", "2.31.0", markers=mode)]
    assert names("linux") == ["urllib3", "idna-ssl"]
    assert names("universal") == ["urllib3", "colorama", "idna-ssl"]          # other platforms yes, dead Pythons and extras no
    assert names("none") == ["urllib3", "colorama", "futures", "idna-ssl"]
    assert dict(registry.direct_requirements("pypi", "requests", "2.31.0"))["urllib3"] in ("<3,>=1.21", ">=1.21,<3")


def test_npm_optional_dependencies_can_be_excluded(offline):
    doc = {"dependencies": {"braces": "~3.0.2", "fsevents": "~2.3.2", "local": "file:../local", "alias": "npm:other@^1"},
           "optionalDependencies": {"fsevents": "~2.3.2"}}
    offline.setattr(registry, "get", lambda url, **k: doc)
    assert registry.direct_requirements("npm", "chokidar", "3.5.3") == [("braces", "~3.0.2"), ("fsevents", "~2.3.2")]
    assert registry.direct_requirements("npm", "chokidar", "3.5.3", optional=False) == [("braces", "~3.0.2")]


# ------------------------------------------------------------------ pipeline
def _sbom(with_ts=True):
    root = Component(name="app", version="1.0.0", purl="pkg:npm/app@1.0.0", bom_ref="root")
    comps = [Component(name="a", version="1.1.0", purl="pkg:npm/a@1.1.0", bom_ref="a"),
             Component(name="e", version="1.1.0", purl="pkg:npm/e@1.1.0", bom_ref="e"),
             Component(name="d", version=None, purl="pkg:npm/d", bom_ref="d")]
    return SBOM(components=comps, dependencies={"root": ["a", "e"], "a": ["d"]}, root=root,
                metadata={"timestamp": TS} if with_ts else {})


def _fake_registry(mp):
    mp.setattr(registry, "package_versions", lambda t, n, ns=None: LIB)
    mp.setattr(registry, "requirements", lambda *a, **k: [])
    mp.setattr(registry, "direct_requirements",
               lambda pt, nm, ver, ns=None, markers="universal", optional=True: [("gone", "^1.0.0")] if nm == "a" else [])


def test_v2_pipeline_uses_lock_time_and_closure(offline):
    _fake_registry(offline)
    rep = pipeline.repair(_sbom(), VeraConfig(use_llm=False, fill_licenses=False, use_locktime=True, lock_model="shared",
                                              eps=0.05, lock_weight=1.0))
    by = {c.name: c for c in rep.sbom.components}
    # a and e are pinned at 1.1.0 = newest 1.x between 2020-06 and 2020-12 -> so was d, although 1.2.0 exists at the timestamp
    assert by["d"].version == "1.1.0" and rep.stats["lock_windows"] == 2
    assert rep.locktime["curve"] and 180 < rep.locktime["median_days_before_ts"] < 366
    assert by["gone"].version == "1.1.0" and by["gone"].repairs[0].method == "closure"
    assert by["gone"].bom_ref in rep.sbom.dependencies["a"] and rep.stats["closure_added"] == 1


def test_v1_configuration_disables_every_v2_component(offline):
    _fake_registry(offline)
    cfg = VeraConfig.v1(use_llm=False, fill_licenses=False, mu_days=30)
    assert not (cfg.use_locktime or cfg.use_siblings or cfg.use_dedupe or cfg.use_closure or cfg.use_llm_proposals
                or cfg.use_root_timestamp) and cfg.agent_version_tasks
    rep = pipeline.repair(_sbom(), cfg)
    by = {c.name: c for c in rep.sbom.components}
    assert by["d"].version == "1.2.0" and "gone" not in by and rep.locktime is None


def test_missing_timestamp_falls_back_to_the_root_release_date(offline):
    _fake_registry(offline)
    offline.setattr(registry, "package_versions",
                    lambda t, n, ns=None: [{"version": "1.0.0", "published": "2020-07-15T00:00:00Z"}] if n == "app" else LIB)
    rep = pipeline.repair(_sbom(with_ts=False), VeraConfig(use_llm=False, fill_licenses=False, use_closure=False))
    assert rep.sbom.metadata["timestamp"] == "2020-07-15T00:00:00Z" and rep.stats["timestamp_inferred"] == 1
    assert {c.name: c.version for c in rep.sbom.components}["d"] == "1.1.0"      # 1.2.0 did not exist yet
    old = pipeline.repair(_sbom(with_ts=False), VeraConfig.v1(use_llm=False, fill_licenses=False))
    assert "timestamp" not in old.sbom.metadata


def test_lock_time_inference_is_opt_in(offline):
    _fake_registry(offline)
    assert VeraConfig().use_locktime is False        # no vuln-F1 gain on the dev split -> not part of the v2 default
    assert VeraConfig().use_dedupe is False
    assert VeraConfig().use_llm_proposals is False   # verified proposals were less accurate than the symbolic choice on dev
    rep = pipeline.repair(_sbom(), VeraConfig(use_llm=False, fill_licenses=False))
    assert rep.locktime is None and {c.name for c in rep.sbom.components} >= {"gone"}     # closure still runs


# ------------------------------------------------------------------ verified LLM proposals
def _uncertain_sbom():
    c = Component(name="core", version="1.2.0", purl="pkg:npm/%40scope/core@1.2.0", bom_ref="c")
    c.candidates = {"1.2.0": 0.6, "1.1.0": 0.4}
    c.repairs.append(pipeline.Repair("version", "^1.0.0", "1.2.0", "constraint+temporal", [], 0.6))
    known = Component(name="util", version="1.1.0", purl="pkg:npm/%40scope/util@1.1.0", bom_ref="u")
    added = Component(name="x", version="1.2.0", purl="pkg:npm/x@1.2.0", bom_ref="x")
    added.candidates = {"1.2.0": 0.5, "1.1.0": 0.5}
    added.repairs.append(pipeline.Repair("component", None, added.purl, "closure", [], 0.5))
    return SBOM(components=[c, known, added], metadata={"timestamp": TS})


@pytest.mark.parametrize("answer,changed,reason", [
    ('{"versions": [{"id": 1, "version": "1.1.0"}]}', True, None),
    ('{"versions": [{"id": 1, "version": "1.1.7"}]}', False, "does not exist"),
    ('{"versions": [{"id": 1, "version": "0.9.0"}]}', False, "violates declared range"),
    ('{"versions": [{"id": 1, "version": "1.3.0"}]}', False, "published after"),
    ('{"versions": [{"id": 1, "version": "1.0.0"}]}', False, "outside the temporal candidate set"),
    ('{"versions": [{"id": 1, "version": null}, {"id": 9, "version": "1.1.0"}]}', False, None),
    ("I do not know.", False, None)])
def test_llm_proposals_are_applied_only_when_verified(offline, answer, changed, reason):
    vs = LIB + [{"version": "0.9.0", "published": "2019-06-01T00:00:00Z"}, {"version": "1.3.0", "published": "2021-09-01T00:00:00Z"}]
    offline.setattr(registry, "package_versions", lambda t, n, ns=None: vs)
    seen = {}
    def fake_chat(model, messages, **k):
        seen["prompt"] = messages[0]["content"]
        return {"content": answer, "tool_calls": [], "usage": {}}
    offline.setattr(proposals, "chat", fake_chat)
    s, traces = _uncertain_sbom(), []
    st = proposals.propose_versions(s, "fake-model", TS, alpha=0.7, traces=traces)
    core = s.components[0]
    assert st["targets"] == 1                                    # closure-added components are not sent to the LLM
    assert "npm @scope/util@1.1.0" in seen["prompt"] and "@scope/core | ^1.0.0 | 1.1.0, 1.2.0" in seen["prompt"]
    assert (core.version == "1.1.0") is changed and st["changed"] == int(changed)
    if changed:
        assert core.purl == "pkg:npm/%40scope/core@1.1.0" and core.repairs[-1].method == "llm-proposal"
        assert core.candidates["1.1.0"] == pytest.approx(0.7 + 0.3 * 0.4) and sum(core.candidates.values()) == pytest.approx(1)
    else:
        assert core.candidates == {"1.2.0": 0.6, "1.1.0": 0.4}
    if reason:
        assert reason in traces[0]["proposal"]["rejected"][0]["reason"] and st["verified"] == 0


def test_a_weakly_trusted_proposal_only_shifts_probability(offline):
    offline.setattr(registry, "package_versions", lambda t, n, ns=None: LIB)
    offline.setattr(proposals, "chat", lambda *a, **k: {"content": '[{"id": 1, "version": "1.1.0"}]', "tool_calls": [], "usage": {}})
    s = _uncertain_sbom()
    s.components[0].candidates = {"1.2.0": 0.9, "1.1.0": 0.1}
    st = proposals.propose_versions(s, "fake-model", TS, alpha=0.3)
    assert s.components[0].version == "1.2.0" and st == {"targets": 1, "chunks": 1, "proposed": 1, "verified": 1, "changed": 0}
    assert s.components[0].candidates["1.1.0"] == pytest.approx(0.3 + 0.7 * 0.1)


# ------------------------------------------------------------------ vulnerability matcher
def test_an_advisory_range_applies_only_to_the_package_it_is_declared_for(monkeypatch):
    adv = {"id": "GHSA-cqqj-4p63-rrmm", "aliases": ["CVE-2019-20444"], "severity": [], "affected": [
        {"eco": "Maven", "name": "io.netty:netty-codec-http", "versions": [],
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "4.1.44"}]}]},
        {"eco": "Maven", "name": "org.jboss.netty:netty", "versions": [],
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}
    monkeypatch.setattr(vuln, "advisories_for", lambda eco, name: (adv,))
    ids = lambda name, ver, **k: [c for c, _, _ in vuln.vulns_for("Maven", name, ver, **k)]
    assert ids("io.netty:netty-codec-http", "4.1.43.Final") == ["CVE-2019-20444"]
    assert ids("io.netty:netty-codec-http", "4.2.17.Final") == []                    # fixed long ago
    assert ids("IO.Netty:netty-codec-http", "4.1.43.Final") == ["CVE-2019-20444"]    # Maven coordinates: case-insensitive
    assert ids("org.jboss.netty:netty", "3.2.10.Final") == ["CVE-2019-20444"]        # the package without a fix
    assert ids("io.netty:netty-codec-http", "4.2.17.Final", strict=False) == ["CVE-2019-20444"]   # v1 behaviour


def test_sbom_without_timestamp_uses_a_fixed_reference_date(monkeypatch):
    from vera import config
    monkeypatch.setenv("VERA_NOW", "2021-01-01T00:00:00Z")
    assert config.reference_now() == _parse_ts("2021-01-01T00:00:00Z")
    d = candidates.temporal_distribution(LIB, "npm", None, mu_days=10)
    assert max(d, key=d.get) == "1.2.0" and math.isclose(d["1.2.0"], 1 - math.exp(-31 / 10), rel_tol=1e-3)
