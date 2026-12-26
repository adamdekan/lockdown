#!/usr/bin/env python3
"""Writes THIRD_PARTY_NOTICES.txt: the licenses of everything that ships inside
the program. Run it after a change of dependencies and after a build of ui/,
which notes the packages it bundles. It stops at a license that is not on the
list below. --check only compares. --sbom VERSION FILE writes the parts as a
CycloneDX list. --rust reads the parts of the bundled
RDP module again (needs crates.io)."""
import base64
import io
import json
import pathlib
import re
import subprocess
import sys
import tarfile
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "THIRD_PARTY_NOTICES.txt"
OWN = ROOT / "ui/licenses"  # texts that the packages themselves lack
NAMES = re.compile(r"(licen[cs]e|copying|notice|unlicense|patents)[^/]*$", re.I)
# How to recognise the licenses that Apache 2.0 software may include like this.
KNOWN = [("Apache-2.0", "Apache License"), ("MPL-2.0", r"Mozilla Public License|MPL 2\.0"), ("OFL-1.1", "SIL OPEN FONT LICENSE"), ("BSD-3-Clause", r"Redistribution and use in source[\s\S]*(Neither the name|may be used to endorse)"), ("BSD-2-Clause", "Redistribution and use in source"),
         ("MIT", "Permission is hereby granted, free of charge"), ("ISC", r"Permission to use, copy, modify, and/?(or)? distribute")]
MPL = {"github.com/go-sql-driver/mysql": "https://github.com/go-sql-driver/mysql", "@novnc/novnc": "https://github.com/novnc/noVNC"}
RDP = "@devolutions/iron-remote-desktop-rdp"


def run(*a, **env):
    import os
    return subprocess.run(a, cwd=ROOT, env={**os.environ, **env}, check=True, capture_output=True, text=True).stdout


def texts(d):
    fs = sorted(p for p in d.iterdir() if NAMES.match(p.name))
    fs = [f for p in fs for f in (sorted(p.iterdir()) if p.is_dir() else [p])]
    return [p.read_text(errors="replace").strip().replace("\r\n", "\n") for p in fs if p.suffix not in (".go", ".js")]


def kind(name, ts):
    k = [n for n, pat in KNOWN if any(re.search(pat, t) for t in ts)]
    if not k:
        sys.exit(f"{name}: no license that is known here, look at it")
    return next((n for n, pat in KNOWN if re.search(pat, ts[0])), k[0])  # the main text comes first


def go():
    mods = {}
    for o, a in (("linux", "amd64"), ("linux", "arm64"), ("darwin", "arm64"), ("windows", "amd64")):
        for x in run("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}|{{.Version}}|{{.Dir}}{{end}}{{end}}", "./cmd/lockdown", GOOS=o, GOARCH=a, CGO_ENABLED="0").split():
            n, v, d = x.split("|")
            mods[n] = (v, texts(pathlib.Path(d)))
    root = pathlib.Path(run("go", "env", "GOROOT").strip())
    lic = root / "LICENSE"
    mods["Go standard library"] = (run("go", "env", "GOVERSION").strip(), [lic.read_text().strip()])
    return mods


def web():
    out, base = {}, ROOT / "ui/node_modules"
    pages = sorted((ROOT / "ui/.bundled").glob("*.json"))
    if len(pages) != 2:
        sys.exit("build ui/ first")
    fixed = ["@fontsource-variable/inter", "@fontsource-variable/jetbrains-mono", "@iconify-json/lucide"]
    for n in sorted({x for p in pages for x in json.loads(p.read_text())} | set(fixed)):
        own = OWN / (n.split("/")[-1] + ".txt")
        out[n] = (json.loads((base / n / "package.json").read_text())["version"], texts(base / n) or [own.read_text().strip()])
    return out


def rust():
    """The RDP module is WebAssembly. The paths in its panic messages name its parts."""
    s = (ROOT / "ui/node_modules" / RDP / "iron-remote-desktop-rdp.js").read_text()
    b = base64.b64decode(max(re.findall(r"[A-Za-z0-9+/=]{10000,}", s), key=len))
    get = lambda u: urllib.request.urlopen(urllib.request.Request(u, headers={"User-Agent": "license-check"})).read()
    ok = {"MIT", "Apache-2.0", "BSD-3-Clause", "Unicode-3.0"}
    by = {}
    for x in sorted({x.decode() for x in re.findall(rb"index\.crates\.io-[0-9a-f]+/([a-zA-Z0-9_\-]+-\d[\w.\-+]*)/", b)}):
        n, v = re.match(r"(.+?)-(\d+\.\d+.*)", x).groups()
        with tarfile.open(fileobj=io.BytesIO(get(f"https://crates.io/api/v1/crates/{n}/{v}/download"))) as t:
            fs = {m.name.split("/", 1)[1]: t.extractfile(m).read().decode(errors="replace") for m in t.getmembers() if m.isfile() and m.name.count("/") == 1}
        lic = re.search(r'^license = "(.*)"', fs["Cargo.toml"], re.M)[1]
        if not ok & set(re.split(r" OR |/", lic)):
            sys.exit(f"{x}: {lic}, look at it")
        ts = [fs[k].strip().replace("\r\n", "\n") for k in sorted(fs) if NAMES.match(k)]
        if "MIT" in lic and len(ts) > 1:  # one of the licenses offered is enough
            ts = [y for y in ts if "Permission is hereby granted" in y or not re.search("Apache License|unlicense", y, re.I)] or ts
        by.setdefault("\n\n".join(ts) or f"({lic}, the package has no text of its own)", []).append(f"{x} ({lic})")
    mit = get("https://raw.githubusercontent.com/Devolutions/IronRDP/master/LICENSE-MIT").decode().strip()
    parts = ["IronRDP, https://github.com/Devolutions/IronRDP, MIT OR Apache-2.0, used under MIT.\n\n" + mit,
             "It contains these Rust packages, as far as they can be read from the module:"] + [", ".join(v) + "\n\n" + k for k, v in by.items()]
    (OWN / "iron-remote-desktop-rdp.txt").write_text("\n\n- - -\n\n".join(parts) + "\n")


def sbom(version, out, parts):
    files = {}
    for line in (ROOT / "go.sum").read_text().splitlines():
        n, v, h = line.split()
        files[n, v] = h
    def part(n, v, k):
        if n == "Go standard library":
            n, v, purl = "stdlib", v.removeprefix("go"), f"pkg:golang/stdlib@{v.removeprefix('go')}"
        elif (n, v) in files:
            purl = f"pkg:golang/{n}@{v}"
        else:
            purl = f"pkg:npm/{n.replace('@', '%40')}@{v}"
        return {"type": "library", "bom-ref": purl, "name": n, "version": v, "licenses": [{"license": {"id": k}}], "purl": purl}
    me = f"pkg:golang/github.com/adamdekan/lockdown@{version}"
    cs = sorted((part(*p) for p in parts), key=lambda c: c["purl"])
    pathlib.Path(out).write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "bom-ref": me, "name": "lockdown", "version": version, "licenses": [{"license": {"id": "Apache-2.0"}}], "purl": me}},
        "components": cs, "dependencies": [{"ref": me, "dependsOn": [c["bom-ref"] for c in cs]}]}, indent=1) + "\n")


def main():
    if "--rust" in sys.argv:
        rust()
    if not OUT.exists():
        OUT.touch()  # the program embeds it, so go list needs one
    by, table, parts = {}, [], []
    for n, (v, ts) in {**go(), **web()}.items():
        k = kind(n, ts)
        table.append(f"  {n} {v}  {k}" + (f"\n    unchanged, its source is at {MPL[n]}" if k == "MPL-2.0" else ""))
        if k == "MPL-2.0" and n not in MPL:
            sys.exit(f"{n}: say where its source is")
        parts.append((n, v, k))
        for t in ts:
            by.setdefault(t, []).append(f"{n} {v}")
    text = ("Lockdown contains the software below. Each part keeps its own license.\n\n" + "\n".join(table) + "\n\n" +
            "\n".join("=" * 78 + "\n" + ", ".join(v) + "\n" + "=" * 78 + "\n\n" + k + "\n" for k, v in by.items()))
    if "--sbom" in sys.argv:
        v, out = sys.argv[sys.argv.index("--sbom") + 1:][:2]
        sbom(v, out, parts)
        return
    if "--check" in sys.argv:
        if not OUT.exists() or OUT.read_text() != text:
            sys.exit("THIRD_PARTY_NOTICES.txt is not up to date, run scripts/notices.py")
        return
    OUT.write_text(text)
    print(f"{len(table)} parts, {len(by)} texts, {len(text) // 1024} KB")


main()
