"""Batched LLM version proposals that are applied only when verified (VERA v2).

Why: on heavily degraded SBOMs a zero-shot LLM recovers more versions than the symbolic core because it knows which
packages are released together, but it invents values. Here the LLM is only a *proposal generator*:
  1. one call per batch of components whose version is still uncertain, with the still-known components as context;
  2. every proposal must (a) exist in the registry, (b) satisfy the declared range, (c) be published before the SBOM
     timestamp and (d) lie in the support of the component's temporal candidate distribution;
  3. a verified proposal updates that distribution softly:  P' = alpha * delta(v_llm) + (1 - alpha) * P.
Rejected proposals change nothing, so the LLM cannot introduce a value the registry does not back.
"""
from __future__ import annotations
from ..model import SBOM, Component, Repair
from ..evidence import registry
from ..candidates import eco_of
from ..versions import looks_like_range, sort_versions
from .. import prioritizer
from .llm_client import chat, extract_json
from .verifier import check_version

PROMPT = """You help repair a Software Bill of Materials (SBOM) that was generated on {ts}.
Some components lost their exact version. Packages of one project are often released together (release trains such
as @babel/*, org.springframework:*, com.fasterxml.jackson.*), and the versions that are still known show how recent
the project's dependencies were at that date. Use this to give, for every target, the exact version it most likely had.
Rules:
- only versions that really exist and were published on or before {ts};
- respect the declared range when one is given;
- when candidates are listed, prefer one of them;
- answer null when you do not know. Never invent a version.
Answer ONLY with JSON: {{"versions": [{{"id": 1, "version": "1.2.3"}}, {{"id": 2, "version": null}}]}}

Known components (ecosystem name@version):
{known}

Targets (id | ecosystem | name | declared range | candidate versions):
{rows}"""

SYMBOLIC = {"constraint+temporal", "newest-satisfying", "co-constraint"}


def _identity(c: Component):
    p = c.purl_obj()
    if not p or p.type not in ("pypi", "npm", "maven") or (p.type == "maven" and not p.namespace):
        return None
    return p.type, p.namespace, p.name


def targets(s: SBOM) -> list[tuple[float, Component]]:
    """Components of the input SBOM whose version was filled in symbolically and is still uncertain,
    most vulnerability-relevant first (VUG value)."""
    out = []
    for c in s.components:
        if len(c.candidates) < 2 or not _identity(c):
            continue
        fields = {r.field: r for r in c.repairs}
        if "component" in fields or "version" not in fields or fields["version"].method not in SYMBOLIC:
            continue
        out.append((prioritizer.version_task_value(eco_of(_identity(c)[0]), c.osv_name(), c.candidates), c))
    out.sort(key=lambda x: -x[0])
    return out


def _known_lines(s: SBOM, chunk: list[Component], limit: int = 80) -> str:
    want = {(i[0], (i[1] or "").lower()) for i in map(_identity, chunk) if i and i[1]}
    same, other = [], []
    for c in s.components:
        i = _identity(c)
        if not i or not c.version or looks_like_range(c.version) or any(r.field in ("version", "component") for r in c.repairs):
            continue
        line = f"{i[0]} {c.osv_name()}@{c.version}"
        (same if (i[0], (i[1] or "").lower()) in want else other).append(line)
    lines = same[:limit] + other[:max(limit - len(same), 0)]
    return "\n".join(lines) if lines else "(none)"


def propose_versions(s: SBOM, model: str, ts: str | None, alpha: float = 0.7, chunk: int = 60, max_chunks: int = 6,
                     use_verifier: bool = True, traces: list | None = None, n_cands: int = 8) -> dict:
    st = {"targets": 0, "chunks": 0, "proposed": 0, "verified": 0, "changed": 0}
    tg = targets(s)
    st["targets"] = len(tg)
    for k in range(0, min(len(tg), chunk * max_chunks), chunk):
        part = tg[k:k + chunk]
        rows = []
        for n, (_, c) in enumerate(part, 1):
            pt, ns, nm = _identity(c)
            declared = next((r.old for r in c.repairs if r.field == "version" and r.old), None) or ""
            top = sorted(c.candidates, key=c.candidates.get, reverse=True)[:n_cands]
            rows.append(f"{n} | {pt} | {c.osv_name()} | {declared} | {', '.join(sort_versions(top, eco_of(pt)))}")
        prompt = PROMPT.format(ts=ts or "an unknown date", known=_known_lines(s, [c for _, c in part]), rows="\n".join(rows))
        try:
            r = chat(model, [{"role": "user", "content": prompt}], max_tokens=4000)
        except Exception as e:
            if traces is not None:
                traces.append({"component": f"{len(part)} components", "kind": "proposal", "value": 0.0, "accepted": False,
                               "reason": f"LLM error: {e}"[:200], "proposal": None, "steps": 1, "tool_calls": 0})
            continue
        st["chunks"] += 1
        j = extract_json(r["content"])
        if isinstance(j, dict):   # {"versions": [...]}, or a single bare item
            items = j["versions"] if isinstance(j.get("versions"), list) else [j] if "id" in j else []
        else:
            items = j if isinstance(j, list) else []
        accepted, rejected = [], []
        for it in items:
            if not isinstance(it, dict) or not it.get("version"):
                continue
            try:
                val, c = part[int(it["id"]) - 1]
            except (ValueError, TypeError, IndexError, KeyError):
                continue
            ver = str(it["version"]).strip().lstrip("vV") if str(it["version"]).strip()[:1] in "vV" else str(it["version"]).strip()
            st["proposed"] += 1
            pt, ns, nm = _identity(c)
            ok, why = True, "verifier disabled"
            if use_verifier:
                declared = next((r.old for r in c.repairs if r.field == "version" and r.old), None)
                vs = registry.package_versions(pt, nm, ns) or []
                ok, why = check_version(pt, c.osv_name(), ver, vs, declared if isinstance(declared, str) else None, ts)
                if ok and ver not in c.candidates:
                    ok, why = False, f"version {ver} is outside the temporal candidate set"
            if not ok:
                rejected.append({"component": c.osv_name(), "version": ver, "reason": why})
                continue
            st["verified"] += 1
            old = c.version
            dist = {v: (1 - alpha) * p for v, p in c.candidates.items()}
            dist[ver] = dist.get(ver, 0.0) + alpha
            z = sum(dist.values())
            dist = {v: p / z for v, p in sorted(dist.items(), key=lambda x: -x[1])}
            mode = max(dist, key=dist.get)
            c.candidates = dist
            accepted.append({"component": c.osv_name(), "version": ver, "was": old, "applied": mode == ver})
            if mode != old:
                st["changed"] += 1
                c.version = mode
                p = c.purl_obj()
                if p:
                    from packageurl import PackageURL
                    c.purl = PackageURL(type=p.type, namespace=p.namespace, name=p.name, version=mode, qualifiers=p.qualifiers).to_string()
                c.repairs.append(Repair("version", old, mode, "llm-proposal",
                                        [f"LLM proposal {ver} verified: exists in the registry, satisfies the declared range, "
                                         f"published before the SBOM timestamp, inside the temporal candidate set"], dist[mode]))
        if traces is not None:
            traces.append({"component": f"{len(part)} components (batch {k // chunk + 1})", "kind": "proposal",
                           "value": float(sum(v for v, _ in part)), "accepted": bool(accepted),
                           "reason": f"{len(accepted)} verified, {len(rejected)} rejected of {len(accepted) + len(rejected)} proposals",
                           "proposal": {"accepted": accepted, "rejected": rejected}, "steps": 1, "tool_calls": 0})
    return st
