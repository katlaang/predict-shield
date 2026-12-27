"""Static analysis baselines: cppcheck, Flawfinder, GCC -fanalyzer, Clang static analyzer, Semgrep.

Each tool's findings are mapped to the study categories by the fixed tables below. Unmapped rule
identifiers fall into OTHER and are not scored. Programs are analysed, never compiled to
executables or run.

  python static_tools.py --src-dir DIR --names FILE --out OUT.jsonl --semgrep-rules DIR
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import re
import subprocess
import tempfile
import time
from pathlib import Path

TIMEOUT = 120

CPPCHECK = {
    "BND": {"arrayIndexOutOfBounds", "arrayIndexOutOfBoundsCond", "bufferAccessOutOfBounds",
            "outOfBounds", "negativeIndex", "pointerOutOfBounds", "pointerOutOfBoundsCond",
            "objectIndex", "invalidscanf", "insecureCmdLineArgs", "possibleBufferAccessOutOfBounds",
            "arrayIndexThenCheck", "bufferNotZeroTerminated", "terminateStrncpy",
            "negativeMemoryAllocationSize", "sizeArgumentAsChar", "overlappingWriteFunction"},
    "NULL": {"nullPointer", "nullPointerRedundantCheck", "nullPointerArithmetic",
             "nullPointerArithmeticRedundantCheck", "nullPointerDefaultArg", "ctunullpointer"},
    "ALLOC": {"nullPointerOutOfMemory", "nullPointerOutOfResources", "ctunullpointerOutOfMemory"},
    "PTR": {"doubleFree", "deallocuse", "deallocret", "deallocDealloc", "mismatchAllocDealloc",
            "returnDanglingLifetime", "danglingLifetime", "invalidLifetime", "autoVariables",
            "invalidFree", "autovarInvalidDeallocation", "returnLocalVariable",
            "danglingTemporaryLifetime", "uninitDerefMemory"},
    "LEAK": {"memleak", "memleakOnRealloc", "leakReturnValNotUsed", "leakNoVarFunctionCall"},
    "DIV": {"zerodiv", "zerodivcond"},
    "OVF": {"integerOverflow", "integerOverflowCond"},
}

FLAWFINDER_BND_CWES = {"119", "120", "121", "122", "125", "126", "127", "131", "170", "785", "787"}

GCC = {
    "BND": {"-Wanalyzer-out-of-bounds", "-Wanalyzer-tainted-array-index", "-Wanalyzer-tainted-size",
            "-Wanalyzer-tainted-offset", "-Wanalyzer-allocation-size", "-Warray-bounds",
            "-Wstringop-overflow", "-Wformat-overflow", "-Wstringop-overread"},
    "NULL": {"-Wanalyzer-null-dereference", "-Wanalyzer-null-argument", "-Wanalyzer-deref-before-check"},
    "ALLOC": {"-Wanalyzer-possible-null-dereference", "-Wanalyzer-possible-null-argument"},
    "PTR": {"-Wanalyzer-use-after-free", "-Wanalyzer-double-free", "-Wanalyzer-free-of-non-heap",
            "-Wanalyzer-mismatching-deallocation", "-Wanalyzer-use-of-pointer-in-stale-stack-frame",
            "-Wreturn-local-addr", "-Wfree-nonheap-object", "-Wuse-after-free"},
    "LEAK": {"-Wanalyzer-malloc-leak"},
    "DIV": {"-Wanalyzer-tainted-divisor", "-Wdiv-by-zero"},
}

CLANG = {
    "BND": {"alpha.security.ArrayBoundV2", "alpha.security.ArrayBound", "alpha.unix.cstring.OutOfBounds",
            "alpha.unix.cstring.NotNullTerminated", "security.insecureAPI.gets",
            "security.insecureAPI.strcpy", "alpha.security.ReturnPtrRange", "security.ArrayBound"},
    "NULL": {"core.NullDereference", "core.NonNullParamChecker", "unix.cstring.NullArg"},
    "PTR": {"unix.MismatchedDeallocator", "core.StackAddressEscape", "alpha.core.StackAddressAsyncEscape"},
    "DIV": {"core.DivideZero"},
    "OVF": {"alpha.security.MallocOverflow"},
}

SEMGREP = {
    "BND": ("insecure-use-gets-fn", "insecure-use-scanf-fn", "insecure-use-strcat-fn",
            "insecure-use-string-copy-fn"),
    "PTR": ("double-free", "function-use-after-free", "use-after-free"),
}


def _lookup(table: dict, key: str) -> str:
    for cat, ids in table.items():
        if key in ids:
            return cat
    return "OTHER"


def _run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT, errors="replace", **kw)


def cppcheck(path: Path) -> list[dict]:
    p = _run(["cppcheck", "--enable=warning,style,portability", "--inconclusive", "--xml",
              "--xml-version=2", "--quiet", str(path)])
    out = []
    for m in re.finditer(r'<error id="([^"]+)"[^>]*>(.*?)</error>', p.stderr, re.S):
        rid, body = m.group(1), m.group(2)
        loc = re.search(r'<location file="[^"]*" line="(\d+)"', body)
        if loc:
            out.append({"line": int(loc.group(1)), "rule": rid, "category": _lookup(CPPCHECK, rid)})
    return out


def flawfinder(path: Path) -> list[dict]:
    p = _run(["flawfinder", "--csv", "--quiet", "--dataonly", str(path)])
    out = []
    for row in csv.DictReader(io.StringIO(p.stdout)):
        cwes = set(re.findall(r"CWE-(\d+)", row.get("CWEs", "")))
        cat = "BND" if cwes & FLAWFINDER_BND_CWES else ("OVF" if "190" in cwes else "OTHER")
        out.append({"line": int(row["Line"]), "rule": f'{row["Category"]}:{row["Name"]}', "category": cat})
    return out


def gcc_analyzer(path: Path) -> list[dict]:
    p = _run(["gcc", "-fanalyzer", "-fdiagnostics-format=json", "-c", str(path), "-o", "/dev/null"])
    try:
        diags = json.loads(p.stderr.strip().splitlines()[-1]) if p.stderr.strip() else []
    except (json.JSONDecodeError, IndexError):
        diags = []
    out = []
    for d in diags:
        if d.get("kind") not in ("warning", "error"):
            continue
        opt = d.get("option", "") or ""
        locs = d.get("locations") or []
        if not locs or "caret" not in locs[0]:
            continue
        out.append({"line": int(locs[0]["caret"]["line"]), "rule": opt, "category": _lookup(GCC, opt)})
    return out


def clang_analyzer(path: Path) -> list[dict]:
    with tempfile.TemporaryDirectory() as td:
        sarif = Path(td) / "out.sarif"
        _run(["clang", "--analyze", "-Xclang", "-analyzer-output=sarif", "-o", str(sarif),
              "-Xclang", "-analyzer-checker=core,unix,security,alpha.security,alpha.unix.cstring",
              str(path)])
        if not sarif.exists():
            return []
        try:
            results = json.loads(sarif.read_text())["runs"][0]["results"]
        except (json.JSONDecodeError, KeyError, IndexError):
            return []
    out = []
    for r in results:
        rid = r.get("ruleId", "")
        msg = r.get("message", {}).get("text", "").lower()
        cat = _lookup(CLANG, rid)
        if rid == "unix.Malloc":
            cat = "LEAK" if "leak" in msg else ("PTR" if any(w in msg for w in ("freed", "released", "double", "after")) else "OTHER")
        elif rid == "core.CallAndMessage" and "null" in msg:
            cat = "NULL"
        try:
            line = int(r["locations"][0]["physicalLocation"]["region"]["startLine"])
        except (KeyError, IndexError):
            continue
        out.append({"line": line, "rule": rid, "category": cat})
    return out


TOOLS = ("cppcheck", "flawfinder", "gcc", "clang", "semgrep")


def analyse(path: Path) -> dict:
    res = {}
    for name, fn in (("cppcheck", cppcheck), ("flawfinder", flawfinder), ("gcc", gcc_analyzer),
                     ("clang", clang_analyzer)):
        t0 = time.monotonic()
        try:
            res[name] = {"findings": fn(path), "error": None}
        except subprocess.TimeoutExpired:
            res[name] = {"findings": [], "error": "timeout"}
        res[name]["seconds"] = round(time.monotonic() - t0, 2)
    return res


def semgrep_batch(paths: list[Path], rules: str) -> dict[str, list[dict]]:
    """One Semgrep invocation over many files (its start-up cost dominates per-file runs)."""
    out = {p.name: [] for p in paths}
    for i in range(0, len(paths), 200):
        chunk = paths[i:i + 200]
        p = subprocess.run(["semgrep", "--metrics=off", "--disable-version-check", "--config", rules,
                            "--json", "-q", *map(str, chunk)], capture_output=True, text=True,
                           timeout=1800, errors="replace")
        try:
            results = json.loads(p.stdout)["results"]
        except (json.JSONDecodeError, KeyError):
            raise RuntimeError("semgrep produced no JSON: " + p.stderr[-500:])
        for r in results:
            rid = r["check_id"].rsplit(".", 1)[-1]
            cat = "OTHER"
            for c, ids in SEMGREP.items():
                if rid in ids:
                    cat = c
            out[Path(r["path"]).name].append({"line": int(r["start"]["line"]), "rule": rid, "category": cat})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src-dir", required=True)
    ap.add_argument("--names", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--semgrep-rules", required=True)
    args = ap.parse_args()
    names = [n.strip() for n in Path(args.names).read_text().splitlines() if n.strip()]
    paths = [Path(args.src_dir) / n for n in names]
    t0 = time.monotonic()
    sem = semgrep_batch(paths, args.semgrep_rules)
    sem_seconds = round((time.monotonic() - t0) / max(1, len(paths)), 3)
    with open(args.out, "w") as fp:
        for path in paths:
            res = analyse(path)
            res["semgrep"] = {"findings": sem[path.name], "error": None, "seconds": sem_seconds}
            fp.write(json.dumps({"name": path.name, "tools": res}) + "\n")
            fp.flush()


if __name__ == "__main__":
    main()
