"""Reference inventory, gap labels and SBOM variants for each release.

    python -m study.inventory pilot|main|all [--jobs 4]

Reference R_ref = resolved Maven tree of the released POM, restricted to the scopes the SBOM declares it covers
(property maven.scopes; compile,runtime when the SBOM does not declare it),
plus components shaded into the released JAR (META-INF/maven/**/pom.properties). Each reference component gets a
confidence level from the bytecode layer: 'code' (some JAR in the closure refers to a package it defines),
'nocode' (it defines classes nobody refers to), 'noclass' (pom-type / resource-only artifact), 'shaded'.

Labels of a reference component c against the published SBOM S_pub (by groupId:artifactId):
  D1           absent from S_pub under any identifier
  D2-group     present with another groupId (same artifactId)       D2-nopurl  present, no maven purl
  D2-purlform  purl not in canonical form
  D3-missing   no usable version anywhere (missing / placeholder)    D3-range   a version range
  D3-fieldonly version only in the 'version' field (purl has none)   D3-purlonly version only in the purl
  D3-wrong     version differs from the reference
  D4-unreach   present but not reachable from the root through S_pub's dependency graph
S_pub components that are not in R_ref are 'extra' (X-scope: excluded scope of the same tree, X-sibling: same
groupId as the root, X-other).

Variants written to inventory/<key>/variants/: pub (the published file as is), canon (same information, canonical
form), ref, fixD1 / fixD2 / fixD3 (pub with one gap family repaired from the reference), fixD23 (identifier and
version repaired together, for components carrying both), fixall. A component may carry several labels.
"""
from __future__ import annotations
import argparse
import re
import copy
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import pandas as pd
from study.common import (RAW, WORK, INV, DEFAULT_SCOPES, save, load, parse_purl, canon_purl, is_placeholder,
                          is_range)
from study import bytecode
from study.fetch import download, base_url, JARS, samples


# ------------------------------------------------------------------ published SBOM
def _flatten(comps, out):
    for c in comps or []:
        out.append(c)
        _flatten(c.get("components"), out)
    return out


def coords(c: dict) -> dict:
    pp = parse_purl(c.get("purl"))
    if pp and pp["type"] == "maven":
        g, a, vp = pp["namespace"], pp["name"], pp["version"]
    else:
        g, a, vp = c.get("group"), c.get("name"), None
    return {"g": (g or "").strip(), "a": (a or "").strip(), "v_purl": vp, "v_field": c.get("version"),
            "purl": c.get("purl"), "purl_type": pp["type"] if pp else None, "purl_canonical": bool(pp and pp["canonical"]),
            "bom_ref": c.get("bom-ref"), "scope": c.get("scope"), "type": c.get("type")}


def eff_version(x: dict) -> str | None:
    for v in (x["v_purl"], x["v_field"]):
        if not is_placeholder(v):
            return str(v).strip()
    return None


def parse_sbom(path: Path) -> dict:
    j = load(path)
    md = j.get("metadata") or {}
    props = {p.get("name"): p.get("value") for p in md.get("properties") or []}
    tools = md.get("tools") or []
    if isinstance(tools, dict):
        tools = tools.get("components") or []
    tool = "; ".join(f"{t.get('name')} {t.get('version', '')}".strip() for t in tools) or "?"
    root = coords(md.get("component") or {})
    comps = [coords(c) for c in _flatten(j.get("components"), [])]
    deps = {d.get("ref"): list(d.get("dependsOn") or []) for d in j.get("dependencies") or []}
    return {"spec": j.get("specVersion"), "tool": tool, "props": props, "root": root, "components": comps,
            "deps": deps, "has_compositions": bool(j.get("compositions"))}


def reachable(sb: dict) -> set[str]:
    start = sb["root"]["bom_ref"]
    seen, stack = set(), [start] if start else []
    while stack:
        n = stack.pop()
        if n in seen:
            continue
        seen.add(n)
        stack.extend(sb["deps"].get(n, []))
    return seen


# ------------------------------------------------------------------ reference
def tree_nodes(tree: dict) -> list[dict]:
    out = []

    # effective scope along the path: a node reached only through a test dependency is test, one reached through a
    # provided dependency is at most provided (dependencyManagement can print another scope on such nodes)
    rank = {"test": 0, "provided": 1, "system": 1, "runtime": 2, "compile": 3}

    def walk(n, parent, inherited):
        for ch in n.get("children") or []:
            sc = ch.get("scope") or "compile"
            if inherited is not None and rank.get(inherited, 3) < rank.get(sc, 3):
                sc = inherited
            out.append({"g": ch["groupId"], "a": ch["artifactId"], "v": ch["version"], "type": ch.get("type") or "jar",
                        "classifier": ch.get("classifier") or "", "scope": sc, "printed_scope": ch.get("scope") or "compile",
                        "optional": ch.get("optional") == "true", "parent": parent, "depth": 0 if parent is None else 1})
            walk(ch, f"{ch['groupId']}:{ch['artifactId']}", sc)
    walk(tree, None, None)
    return out


def dep_jar(n: dict) -> Path | None:
    if n["type"] not in ("jar", "bundle", "maven-plugin", "test-jar", "ejb"):
        return None
    cl = f"-{n['classifier']}" if n["classifier"] else ""
    p = JARS / n["g"].replace(".", "/") / n["a"] / n["v"] / f"{n['a']}-{n['v']}{cl}.jar"
    ok = download(f"{base_url(n['g'], n['a'], n['v'])}/{n['a']}-{n['v']}{cl}.jar", p)
    return p if ok else None


def sbom_scopes(sb: dict) -> tuple[str, ...]:
    s = sb["props"].get("maven.scopes")
    if s:
        return tuple(x.strip() for x in s.split(",") if x.strip())
    m = re.search(r"((?:compile|provided|runtime|system|test)(?:\+(?:compile|provided|runtime|system|test))+)", sb["tool"])
    if m:            # plugin 2.7.5–2.7.6 wrote the goal and scopes into the tool name
        return tuple(m.group(1).split("+"))
    # no declaration: only what ships at runtime (compile, runtime). A missing provided/system dependency is then a
    # scope convention (D0), not a gap: older plugin versions do not record the scopes they were configured with.
    return ("compile", "runtime")


def label_components(pub: list[dict], ref: dict, reach: set, has_graph: bool) -> tuple[list[dict], set]:
    """Label every reference component against the published components. A component can carry several labels at
    once (e.g. no groupId, no purl and a placeholder version -> D2-nogroup, D2-nopurl, D3-missing); the labels are
    a classification, attribution of lost alerts to labels is done later from the repair variants (analyze.attribute).

    Matching: same groupId:artifactId; otherwise the same artifactId with no groupId (any version: the name is the
    only identifier left, so a different version is D2-nogroup + D3-wrong), or under another groupId when the version
    agrees or is unknown. Two concrete versions under two different groupIds are two libraries (asm:asm 3.1 vs
    org.ow2.asm:asm 9.1), so the reference one is D1."""
    by_ga, by_a = {}, {}
    for c in pub:
        by_ga.setdefault(f"{c['g']}:{c['a']}".lower(), []).append(c)
        by_a.setdefault(c["a"].lower(), []).append(c)
    labels, matched_pub = [], set()
    for k, r in ref.items():
        cs = by_ga.get(k)
        flags, pc = [], None
        if cs:
            pc = next((c for c in cs if eff_version(c) == r["v"]), cs[0])
        else:
            alt = [c for c in by_a.get(r["a"].lower(), []) if c["g"].lower() != r["g"].lower() and id(c) not in matched_pub
                   and (not c["g"] or eff_version(c) == r["v"] or is_placeholder(eff_version(c)))]
            alt.sort(key=lambda c: eff_version(c) != r["v"])          # a same-version candidate first
            if alt:
                pc = alt[0]
                flags.append("D2-group" if pc["g"] else "D2-nogroup")
            else:
                flags.append("D1")
        if pc is not None:
            matched_pub.add(id(pc))
            if pc["purl_type"] != "maven":
                flags.append("D2-nopurl")
            elif not pc["purl_canonical"]:
                flags.append("D2-purlform")
            vp, vf = pc["v_purl"], pc["v_field"]
            if is_placeholder(vp) and is_placeholder(vf):
                flags.append("D3-missing")
            else:
                ev = eff_version(pc)
                if is_range(ev):
                    flags.append("D3-range")
                elif ev != r["v"]:
                    flags.append("D3-wrong")
                if pc["purl_type"] == "maven" and is_placeholder(vp) and not is_placeholder(vf):
                    flags.append("D3-fieldonly")
                if not is_placeholder(vp) and is_placeholder(vf):
                    flags.append("D3-purlonly")
            if has_graph and pc["bom_ref"] not in reach:
                flags.append("D4-unreach")
        labels.append({"ga": k, "g": r["g"], "a": r["a"], "v_ref": r["v"], "scope": r["scope"], "depth": r["depth"],
                       "source": r["source"], "confidence": r["confidence"], "flags": flags,
                       "pub_g": pc["g"] if pc else None, "pub_v_purl": pc["v_purl"] if pc else None,
                       "pub_v_field": pc["v_field"] if pc else None, "pub_purl": pc["purl"] if pc else None,
                       "pub_bom_ref": pc["bom_ref"] if pc else None})
    return labels, matched_pub


def build(key: str) -> dict | None:
    raw, w = RAW / key, WORK / key
    if not (raw / "sbom.cdx.json").exists() or not (w / "tree.json").exists():
        return None
    try:
        sb = parse_sbom(raw / "sbom.cdx.json")
    except Exception as e:
        return {"key": key, "error": f"sbom parse: {e}"}
    tree = load(w / "tree.json")
    rg, ra = tree["groupId"], tree["artifactId"]
    scopes = sbom_scopes(sb)
    nodes = tree_nodes(tree)
    in_scope = [n for n in nodes if n["scope"] in scopes]
    out_scope = {f"{n['g']}:{n['a']}".lower() for n in nodes if n["scope"] not in scopes}

    # bytecode layer
    root_info = bytecode.jar_info(raw / "artifact.jar") if (raw / "artifact.jar").exists() else None
    with ThreadPoolExecutor(6) as ex:
        jars = list(ex.map(dep_jar, in_scope))
    infos = [bytecode.jar_info(p) if p else None for p in jars]
    referenced = set(root_info["refers"]) if root_info else set()
    for inf in infos:
        if inf:
            referenced |= set(inf["refers"])
    ref = {}
    for n, inf in zip(in_scope, infos):
        k = f"{n['g']}:{n['a']}".lower()
        if k in ref or k == f"{rg}:{ra}".lower():      # classifier variants collapse; the root's own g:a is not a dependency
            continue
        if inf is None or not inf["defines"]:
            conf = "noclass"
        else:
            conf = "code" if set(inf["defines"]) & referenced else "nocode"
        ref[k] = {**n, "source": "pom", "confidence": conf}
    if root_info:
        for g, a, v in root_info["shaded"]:
            k = f"{g}:{a}".lower()
            if k == f"{rg}:{ra}".lower() or k in ref or not v or is_placeholder(v):
                continue
            ref[k] = {"g": g, "a": a, "v": v, "type": "jar", "classifier": "", "scope": "shaded", "optional": False,
                      "parent": f"{rg}:{ra}", "depth": 0, "source": "shaded", "confidence": "shaded"}
    unmapped = []
    if root_info:
        provided = set()
        for inf in infos:
            if inf:
                provided |= set(inf["defines"])
        unmapped = sorted(bytecode.external(root_info["refers"], root_info["defines"]) - provided)

    # labels
    root_key = f"{rg}:{ra}".lower()
    pub = [c for c in sb["components"] if f"{c['g']}:{c['a']}".lower() != root_key]
    has_graph = bool(sb["deps"])
    labels, matched_pub = label_components(pub, ref, reachable(sb) if has_graph else set(), has_graph)
    extras = []
    for c in pub:
        if id(c) in matched_pub:
            continue
        k = f"{c['g']}:{c['a']}".lower()
        kind = "X-variant" if k in ref else "X-scope" if k in out_scope else ("X-sibling" if c["g"].lower() == rg.lower() else "X-other")
        extras.append({"ga": k, "v": eff_version(c), "kind": kind, "purl": c["purl"]})

    inv = INV / key
    write_variants(key, sb, ref, labels, (rg, ra, tree["version"]), inv / "variants")
    summ = {"key": key, "root": f"{rg}:{ra}:{tree['version']}", "tool": sb["tool"], "spec": sb["spec"],
            "goal": sb["props"].get("maven.goal"), "scopes": ",".join(scopes), "n_pub": len(pub), "n_ref": len(ref),
            "n_extra": len(extras), "has_graph": has_graph, "has_compositions": sb["has_compositions"],
            "root_jar": root_info is not None, "n_unmapped_pkgs": len(unmapped),
            "n_out_scope": len(out_scope), "env_profiles": env_profiles(raw / "pom.xml"),
            "packaging": packaging(raw / "pom.xml"),
            "declares_scopes": "maven.scopes" in sb["props"] or "+" in sb["tool"]}
    save({"summary": summ, "labels": labels, "extras": extras, "unmapped_packages": unmapped,
          "reference": list(ref.values())}, inv / "inventory.json")
    return summ


M2 = Path(__file__).resolve().parents[1] / "tools" / "cache" / "m2" / "repository"


def _pom_xml(path: Path):
    import xml.etree.ElementTree as ET
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError):
        return None, None
    ns = root.tag[1:].split("}")[0] if root.tag.startswith("{") else ""
    return root, (lambda x: f"{{{ns}}}{x}") if ns else (lambda x: x)


def env_profiles(pom: Path) -> str:
    """Profiles of the released POM and of its parent chain (read from the local Maven repository the resolution
    filled) that the build environment activates (os / jdk / property / file) and that change dependencies: they
    declare dependencies or dependencyManagement, or set a property whose name contains 'version'. The resolved
    tree then depends on the build host, so a difference with the SBOM may come from there, not from the generator.
    Returns e.g. "property@parent:hbase,jdk@self"."""
    kinds, path, depth = set(), pom, 0
    while path is not None and depth < 12:
        root, t = _pom_xml(path)
        if root is None:
            break
        where = "self" if depth == 0 else "parent"
        for pr in root.iter(t("profile")):
            act = pr.find(t("activation"))
            if act is None:
                continue
            ab = (act.findtext(t("activeByDefault")) or "").strip() == "true"
            props = pr.find(t("properties"))
            changes = pr.find(t("dependencies")) is not None or pr.find(t("dependencyManagement")) is not None or \
                (props is not None and any("version" in e.tag.split("}")[-1].lower() for e in props))
            if not changes:
                continue
            for ch in act:
                k = ch.tag.split("}")[-1]
                if k != "activeByDefault" or ab:
                    kinds.add(f"{k}@{where}")
        par = root.find(t("parent"))
        if par is None:
            break
        g, a, v = ((par.findtext(t(x)) or "").strip() for x in ("groupId", "artifactId", "version"))
        path = M2 / g.replace(".", "/") / a / v / f"{a}-{v}.pom"
        path = path if path.exists() else None
        depth += 1
    return ",".join(sorted(kinds))


def packaging(pom: Path) -> str:
    root, t = _pom_xml(pom)
    return ((root.findtext(t("packaging")) if root is not None else None) or "jar").strip()


# ------------------------------------------------------------------ variants
def _cdx(root, comps, deps):
    g, a, v = root
    rref = canon_purl(g, a, v)
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "library", "group": g, "name": a, "version": v, "purl": rref, "bom-ref": rref}},
            "components": comps, "dependencies": deps}


def _canon_comp(g, a, v, ref=None):
    p = canon_purl(g, a, v) if g else None
    c = {"type": "library", "name": a, "bom-ref": ref or p or f"{g}:{a}:{v}"}
    if g:
        c["group"] = g
    if v:
        c["version"] = v
    if p:
        c["purl"] = p
    return c


def _walk_raw(j):
    return _flatten(j.get("components"), [])


# repair variants: every subset of gap families that can co-occur on one component (D1 excludes D2/D3: an absent
# component has no identifier or version to fix), so the effect of each family alone and of D2+D3 together is known
FIXES = {"fixD1": {"D1"}, "fixD2": {"D2"}, "fixD3": {"D3"}, "fixD23": {"D2", "D3"}, "fixall": {"D1", "D2", "D3"}}


def write_variants(key, sb, ref, labels, root, outdir: Path):
    outdir.mkdir(parents=True, exist_ok=True)
    raw = load(RAW / key / "sbom.cdx.json")
    (outdir / "pub.cdx.json").write_text(json.dumps(raw))
    # ref
    comps, deps = [], {}
    rk = canon_purl(*root)
    for k, r in ref.items():
        c = _canon_comp(r["g"], r["a"], r["v"])
        comps.append(c)
        parent = ref.get(r["parent"].lower())["g"] if r["parent"] and r["parent"].lower() in ref else None
        pref = canon_purl(ref[r["parent"].lower()]["g"], ref[r["parent"].lower()]["a"], ref[r["parent"].lower()]["v"]) \
            if parent else rk
        deps.setdefault(pref, []).append(c["bom-ref"])
    (outdir / "ref.cdx.json").write_text(json.dumps(_cdx(root, comps, [{"ref": k, "dependsOn": v} for k, v in deps.items()])))
    # canon: same information as pub, canonical form
    comps = []
    rootk = f"{root[0]}:{root[1]}".lower()
    for c in sb["components"]:
        if f"{c['g']}:{c['a']}".lower() == rootk or not c["a"]:
            continue
        comps.append(_canon_comp(c["g"] or None, c["a"], eff_version(c), c["bom_ref"]))
    deps = [{"ref": (rk if k == sb["root"]["bom_ref"] else k), "dependsOn": v} for k, v in sb["deps"].items()]
    (outdir / "canon.cdx.json").write_text(json.dumps(_cdx(root, comps, deps)))
    # fixes applied to the raw published document
    lab = {l["pub_bom_ref"]: l for l in labels if l["pub_bom_ref"]}
    d1 = [l for l in labels if "D1" in l["flags"]]

    def fixed(classes):
        j = copy.deepcopy(raw)
        j.setdefault("components", [])
        for c in _walk_raw(j):
            l = lab.get(c.get("bom-ref"))
            if not l:
                continue
            f = l["flags"]
            if "D2" in classes and any(x.startswith("D2") for x in f):
                pp = parse_purl(c.get("purl"))
                v = pp["version"] if pp and pp["version"] and not is_placeholder(pp["version"]) else \
                    (c.get("version") if not is_placeholder(c.get("version")) else None)
                c["group"] = l["g"]
                c["purl"] = canon_purl(l["g"], l["a"], v)
            if "D3" in classes and any(x.startswith("D3") for x in f):
                c["version"] = l["v_ref"]
                pp = parse_purl(c.get("purl"))
                if pp and pp["type"] == "maven":
                    c["purl"] = canon_purl(pp["namespace"], pp["name"], l["v_ref"])
        if "D1" in classes:
            for l in d1:
                j["components"].append(_canon_comp(l["g"], l["a"], l["v_ref"], f"study-added:{l['ga']}"))
        return j
    for name, cl in FIXES.items():
        (outdir / f"{name}.cdx.json").write_text(json.dumps(fixed(cl)))


def run(name: str, jobs: int = 4) -> pd.DataFrame:
    keys = samples(name).key.tolist()
    with ThreadPoolExecutor(jobs) as ex:
        res = [r for r in ex.map(_safe, keys) if r]
    df = pd.DataFrame(res)
    df.to_csv(INV / f"summary_{name}.csv", index=False)
    print(len(df), "releases;", df.get("error", pd.Series(dtype=str)).notna().sum(), "errors")
    return df


def _safe(k):
    try:
        return build(k)
    except Exception as e:  # keep going, record
        return {"key": k, "error": repr(e)[:300]}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("set", choices=["pilot", "main", "all", "combo"])
    ap.add_argument("--jobs", type=int, default=4)
    a = ap.parse_args()
    INV.mkdir(parents=True, exist_ok=True)
    run(a.set, a.jobs)
