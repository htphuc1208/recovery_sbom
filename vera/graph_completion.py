"""Recover missing (transitive) components from repaired direct dependencies.
Uses deps.dev dependency graphs for the *edges & declared requirements*, then re-derives each
transitive version with the temporal resolver model at the SBOM timestamp (deps.dev resolves at
its own crawl time, which is not the SBOM's time)."""
from __future__ import annotations
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from .evidence import registry
from .candidates import generate, CandidateSet
from .versions import satisfies

SYS2TYPE = {"NPM": "npm", "PYPI": "pypi", "MAVEN": "maven"}


def _split(ptype: str, name: str):
    if ptype == "maven" and ":" in name:
        g, a = name.split(":", 1)
        return g, a
    if ptype == "npm" and name.startswith("@") and "/" in name:
        s, n = name.split("/", 1)
        return s, n
    return None, name


def transitive_requirements(ptype: str, name: str, namespace: str | None, version: str) -> list[tuple[str, str, str]]:
    """[(dep_full_name, requirement, parent_full_name)] for every edge in the deps.dev graph (excluding SELF)."""
    g = registry.resolved_dependencies(ptype, name, version, namespace)
    if not g:
        return []
    nodes = g.get("nodes", [])
    out = []
    for e in g.get("edges", []):
        try:
            to = nodes[e["toNode"]]["versionKey"]
            frm = nodes[e["fromNode"]]["versionKey"]
        except (IndexError, KeyError):
            continue
        req = e.get("requirement") or to.get("version")
        if ptype == "maven":
            req = to.get("version")  # Maven: nearest-wins resolved version is what the build uses
        out.append((to["name"], req, frm["name"]))
    return out


def sibling_shares(index: dict | None, ptype: str, namespace: str | None) -> dict[str, float] | None:
    """index: {(ptype, namespace): Counter(version)} of exact, unrepaired components -> {version: weight in [0, 1)}.
    weight = k / (n + 1): the share of siblings at that version, shrunk when there are few siblings
    (one sibling -> 0.5, ten agreeing siblings -> 0.91)."""
    if not index or not namespace:
        return None
    c = index.get((ptype, namespace.lower()))
    if not c:
        return None
    n = sum(c.values())
    return {v: k / (n + 1) for v, k in c.items()}


def complete(direct: list[tuple[str, str, str | None, str]], ts: str | None, mu_days: float = 120.0,
             workers: int = 12, temporal: bool = True, t_floor: float | None = None,
             floor_weight: float = 1.0, gen: dict | None = None, sibling_index: dict | None = None,
             kappa: float = 0.0, dedupe: bool = False) -> list[dict]:
    """direct: [(ptype, name, namespace, version)] -> list of recovered components
    {ptype, name, namespace, cands: CandidateSet, via: parent}
    v2: gen = extra `generate` arguments (lock-time posterior); sibling_index/kappa = release-train evidence;
        dedupe = npm installs ONE copy when a version already chosen satisfies another requirement."""
    def _gen(ptype, nm, ns, specs):
        return generate(ptype, nm, ns, specs, ts, mu_days, temporal=temporal, t_floor=t_floor, floor_weight=floor_weight,
                        sibling_boost=sibling_shares(sibling_index, ptype, ns), kappa=kappa, **(gen or {}))

    reqs: dict[tuple[str, str], list[str]] = defaultdict(list)
    via: dict[tuple[str, str], str] = {}
    parents: dict[tuple[str, str], set] = defaultdict(set)
    with ThreadPoolExecutor(workers) as ex:
        results = list(ex.map(lambda d: (d, transitive_requirements(d[0], d[1], d[2], d[3])), direct))
    direct_keys = {(d[0], (f"{d[2]}:{d[1]}" if d[0] == "maven" else f"{d[2]}/{d[1]}" if d[2] else d[1]).lower()) for d in direct}
    for d, edges in results:
        for dep, req, parent in edges:
            k = (d[0], dep)
            if (d[0], dep.lower()) in direct_keys:
                continue
            reqs[k].append(req)
            via.setdefault(k, parent)
            parents[k].add(parent)

    def solve(item):
        (ptype, full), rs = item
        ns, nm = _split(ptype, full)
        uniq = list(dict.fromkeys(rs))
        if ptype == "npm":
            # npm may install several copies; one per distinct requirement group -> take each requirement separately
            out = []
            seen = set()
            order = uniq[:4]
            if dedupe:
                # tightest range first, so that looser ranges can reuse the copy chosen for it
                order = _tight_first(ptype, nm, ns, uniq)
            for r in order:
                if len(out) >= 4:
                    break
                if dedupe and any(satisfies(v, r or "", "npm") for v in seen):
                    continue
                cs = _gen(ptype, nm, ns, [r])
                if cs.mode and cs.mode not in seen:
                    seen.add(cs.mode)
                    out.append(cs)
            return [(ptype, nm, ns, cs, via[(ptype, full)], parents[(ptype, full)]) for cs in out]
        if ptype == "maven":
            # nearest-wins: first requirement seen (closest to a direct dependency)
            cs = _gen(ptype, nm, ns, [uniq[0]])
        else:
            cs = _gen(ptype, nm, ns, uniq)
        return [(ptype, nm, ns, cs, via[(ptype, full)], parents[(ptype, full)])] if cs.dist else []

    out = []
    with ThreadPoolExecutor(workers) as ex:
        for res in ex.map(solve, reqs.items()):
            for ptype, nm, ns, cs, parent, pars in res:
                out.append({"ptype": ptype, "name": nm, "namespace": ns, "cands": cs, "via": parent, "parents": sorted(pars)})
    return out


def _tight_first(ptype: str, nm: str, ns: str | None, specs: list[str]) -> list[str]:
    vs = [v["version"] for v in (registry.package_versions(ptype, nm, ns) or [])]
    eco = {"pypi": "PyPI", "npm": "npm", "maven": "Maven"}[ptype]
    def width(r):
        n = sum(1 for v in vs if satisfies(v, r or "", eco))
        return n if n else 10 ** 9      # unsatisfiable ranges last
    return sorted(specs, key=width)     # stable: ties keep graph order


def _norm(ptype: str, full: str) -> str:
    return registry.norm_pypi(full) if ptype == "pypi" else full.lower()


def closure(nodes: list[tuple[str, str, str | None, str]], ts: str | None, mu_days: float = 120.0, workers: int = 12,
            temporal: bool = True, gen: dict | None = None, sibling_index: dict | None = None, kappa: float = 0.0,
            markers: str = "universal", optional: bool = True, ecosystems: tuple = ("npm", "pypi", "maven"),
            max_rounds: int = 8, max_new: int = 3000) -> list[dict]:
    """Recover components that were dropped from a (non-manifest) SBOM using the closure property of dependency graphs:
    if package A@v is installed, everything A@v requires is installed too.

    nodes: [(ptype, name, namespace, version)] of the components with a version. Iterates to a fixed point: packages
    required by a present component but absent from the SBOM are added (version = temporal model on the requirement),
    then their own requirements are followed. -> [{ptype, name, namespace, cands, via, parents, round}]"""
    present = {(pt, _norm(pt, registry.depsdev_name(pt, nm, ns))) for pt, nm, ns, _ in nodes}
    frontier = [n for n in nodes if n[0] in ecosystems and n[3]]
    out: list[dict] = []
    for rnd in range(max_rounds):
        if not frontier or len(out) >= max_new:
            break
        with ThreadPoolExecutor(workers) as ex:
            res = list(ex.map(lambda n: (n, registry.direct_requirements(n[0], n[1], n[3], n[2], markers, optional)), frontier))
        need: dict[tuple[str, str], dict] = {}
        for (pt, nm, ns, _), reqs in res:
            parent = registry.depsdev_name(pt, nm, ns)
            for dep, spec in reqs:
                k = (pt, _norm(pt, dep))
                if k in present:
                    continue          # (npm could need a second copy; not added: favours precision)
                d = need.setdefault(k, {"name": dep, "specs": [], "parents": []})
                if spec not in d["specs"]:
                    d["specs"].append(spec)
                if parent not in d["parents"]:
                    d["parents"].append(parent)
        if not need:
            break

        def solve(item):
            (pt, _k), d = item
            ns, nm = _split(pt, d["name"])
            specs = d["specs"]
            if pt == "maven":
                specs = specs[:1]     # nearest-wins
            elif len(specs) > 1:
                specs = _tight_first(pt, nm, ns, specs)
            cs = generate(pt, nm, ns, specs, ts, mu_days, temporal=temporal,
                          sibling_boost=sibling_shares(sibling_index, pt, ns), kappa=kappa, **(gen or {}))
            return pt, nm, ns, cs, d

        frontier = []
        with ThreadPoolExecutor(workers) as ex:
            for (k, _d), (pt, nm, ns, cs, d) in zip(need.items(), ex.map(solve, need.items())):
                if not cs.dist or len(out) >= max_new:
                    continue
                present.add(k)
                out.append({"ptype": pt, "name": nm, "namespace": ns, "cands": cs, "via": d["parents"][0],
                            "parents": sorted(d["parents"]), "specs": list(d["specs"]), "round": rnd})
                frontier.append((pt, nm, ns, cs.mode))
    return out
