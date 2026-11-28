"""Bytecode layer of the reference inventory.

For a JAR: the packages it defines, the packages its classes refer to (constant pool: CONSTANT_Class names and every
type descriptor / signature in Utf8 entries that are not string literals), and the components shaded into it
(META-INF/maven/<g>/<a>/pom.properties of another artifact). Per-JAR results are cached in tools/cache/jarindex.sqlite.
Same idea as JBomAudit's jarpkginfo (constant-pool class references -> packages -> artifacts), reimplemented here so
the 6.5 GB artifact archive is not needed.
"""
from __future__ import annotations
import json
import re
import sqlite3
import struct
import threading
import zipfile
from pathlib import Path
from study.common import DATA, TOOLS

_DESC = re.compile(r"L([A-Za-z_$][\w$]*(?:/[\w$]+)+);")
_MR = re.compile(r"^META-INF/versions/\d+/")
_db_lock = threading.Lock()
_db = sqlite3.connect(TOOLS / "cache" / "jarindex.sqlite", check_same_thread=False, timeout=60)
_db.execute("CREATE TABLE IF NOT EXISTS jar (path TEXT PRIMARY KEY, info TEXT)")
JDK = frozenset((DATA / "jdk_packages.txt").read_text().split()) if (DATA / "jdk_packages.txt").exists() else frozenset()


def _pkg(internal: str) -> str | None:
    internal = internal.lstrip("[")
    if internal.startswith("L") and internal.endswith(";"):
        internal = internal[1:-1]
    return internal.rsplit("/", 1)[0] if "/" in internal else None


def class_refs(data: bytes) -> set[str]:
    """Packages referenced by one class file."""
    if data[:4] != b"\xca\xfe\xba\xbe":
        return set()
    n = struct.unpack(">H", data[8:10])[0]
    i, pos = 1, 10
    utf8: dict[int, str] = {}
    classes, strings = [], set()
    while i < n:
        tag = data[pos]
        if tag == 1:
            ln = struct.unpack(">H", data[pos + 1:pos + 3])[0]
            utf8[i] = data[pos + 3:pos + 3 + ln].decode("utf-8", "replace")
            pos += 3 + ln
        elif tag in (3, 4):
            pos += 5
        elif tag in (5, 6):
            pos += 9
            i += 1
        elif tag == 7:
            classes.append(struct.unpack(">H", data[pos + 1:pos + 3])[0]); pos += 3
        elif tag == 8:
            strings.add(struct.unpack(">H", data[pos + 1:pos + 3])[0]); pos += 3
        elif tag in (16, 19, 20):
            pos += 3
        elif tag == 15:
            pos += 4
        elif tag in (9, 10, 11, 12, 17, 18):
            pos += 5
        else:
            break   # malformed / unknown tag: keep what we have
        i += 1
    out = set()
    cls = set(classes)
    for ci in classes:
        p = _pkg(utf8.get(ci, ""))
        if p:
            out.add(p)
    for k, s in utf8.items():
        if k in strings or k in cls or "/" not in s:
            continue
        for m in _DESC.finditer(s):
            p = _pkg(m.group(1))
            if p:
                out.add(p)
    return out


def jar_info(path: Path) -> dict:
    """{defines: [pkg], refers: [pkg], shaded: [[g, a, v]], n_classes}"""
    key = str(path)
    with _db_lock:
        row = _db.execute("SELECT info FROM jar WHERE path=?", (key,)).fetchone()
    if row:
        return json.loads(row[0])
    defines, refers, shaded, n = set(), set(), [], 0
    try:
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                if name.endswith(".class"):
                    nm = _MR.sub("", name)
                    if nm.endswith("module-info.class") or nm.endswith("package-info.class"):
                        continue
                    n += 1
                    if "/" in nm:
                        defines.add(nm.rsplit("/", 1)[0])
                    try:
                        refers |= class_refs(z.read(name))
                    except Exception:
                        pass
                elif name.startswith("META-INF/maven/") and name.endswith("/pom.properties"):
                    props = {}
                    for line in z.read(name).decode("utf-8", "replace").splitlines():
                        if "=" in line and not line.startswith("#"):
                            k, v = line.split("=", 1)
                            props[k.strip()] = v.strip()
                    if props.get("groupId") and props.get("artifactId"):
                        shaded.append([props["groupId"], props["artifactId"], props.get("version")])
    except (zipfile.BadZipFile, OSError):
        pass
    info = {"defines": sorted(defines), "refers": sorted(refers - defines), "shaded": shaded, "n_classes": n}
    with _db_lock:
        _db.execute("INSERT OR REPLACE INTO jar VALUES (?,?)", (key, json.dumps(info)))
        _db.commit()
    return info


def external(refers, own=()) -> set[str]:
    own = set(own)
    return {p for p in refers if p not in own and p not in JDK and not p.startswith(("java/", "jdk/", "sun/"))}
