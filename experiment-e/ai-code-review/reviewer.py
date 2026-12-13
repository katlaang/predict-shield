"""AI reviewer: an open-weight code model served locally by Ollama, with a fixed prompt.

The prompt, decoding settings and model digest are fixed by the protocol before any scored
program is reviewed. Decoding is greedy (temperature 0) with a fixed seed. Output is constrained
to a JSON schema; a reply that cannot be parsed counts as no findings and is reported.

  python reviewer.py --src-dir DIR --names FILE --out OUT.jsonl --model qwen2.5-coder:7b [--shard i --nshards n]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time
import urllib.request
from pathlib import Path

from common import numbered

OLLAMA = "http://127.0.0.1:11434"

SYSTEM = "You are a careful C security code reviewer."

INSTRUCTIONS = """Review the C program below for memory-safety defects that can occur at run time for some input or environment.

Report only these categories:
- out_of_bounds: reading or writing outside an array or buffer, including unbounded scanf("%s"), gets, strcpy, strcat or sprintf into a fixed-size buffer, and off-by-one indexing.
- null_dereference: dereferencing a pointer that can be NULL for a reason other than a failed allocation (for example an unchecked fopen, strtok, strchr, getenv or a NULL argument).
- invalid_pointer: use after free, double free, freeing a non-heap pointer, returning or using a pointer to an expired local variable, or dereferencing an uninitialised pointer.
- unchecked_allocation: using the result of malloc, calloc or realloc without checking for NULL.

Do not report memory leaks, integer overflow, style, portability or performance issues.
Each line of the program is prefixed with its line number. For each defect give the line number where the faulty access happens.
If there are no such defects, return an empty list.

Program:
"""

SCHEMA = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "line": {"type": "integer"},
                    "category": {"type": "string", "enum": ["out_of_bounds", "null_dereference",
                                                             "invalid_pointer", "unchecked_allocation"]},
                    "reason": {"type": "string"},
                },
                "required": ["line", "category", "reason"],
            },
        }
    },
    "required": ["findings"],
}

OPTIONS = {"temperature": 0, "seed": 7, "num_ctx": 8192, "num_predict": 768, "top_k": 1}

CATEGORY = {"out_of_bounds": "BND", "null_dereference": "NULL", "invalid_pointer": "PTR",
            "unchecked_allocation": "ALLOC"}

MAX_CHARS = 24000


def prompt_fingerprint() -> str:
    blob = json.dumps({"system": SYSTEM, "instructions": INSTRUCTIONS, "schema": SCHEMA,
                       "options": OPTIONS}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def parse_reply(text: str) -> tuple[list[dict], bool]:
    try:
        data = json.loads(text)
        items = data["findings"]
        out = []
        for it in items:
            cat = CATEGORY.get(it.get("category"), "OTHER")
            line = int(it["line"])
            out.append({"line": line, "rule": it.get("category"), "category": cat,
                        "reason": str(it.get("reason", ""))[:300]})
        return out, True
    except (json.JSONDecodeError, KeyError, TypeError, ValueError):
        return [], False


def review(source: str, model: str) -> dict:
    body = {
        "model": model,
        "stream": False,
        "format": SCHEMA,
        "options": OPTIONS,
        "messages": [{"role": "system", "content": SYSTEM},
                     {"role": "user", "content": INSTRUCTIONS + numbered(source)}],
    }
    req = urllib.request.Request(OLLAMA + "/api/chat", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    t0 = time.monotonic()
    with urllib.request.urlopen(req, timeout=900) as r:
        resp = json.load(r)
    text = resp.get("message", {}).get("content", "")
    findings, ok = parse_reply(text)
    return {"findings": findings, "parsed": ok, "raw": text[:4000],
            "seconds": round(time.monotonic() - t0, 2),
            "prompt_tokens": resp.get("prompt_eval_count"), "output_tokens": resp.get("eval_count")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src-dir", required=True)
    ap.add_argument("--names", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--nshards", type=int, default=1)
    args = ap.parse_args()
    names = [n.strip() for n in Path(args.names).read_text().splitlines() if n.strip()]
    names = names[args.shard::args.nshards]
    with open(args.out, "w") as fp:
        for n in names:
            src = (Path(args.src_dir) / n).read_text(errors="replace")
            try:
                res = review(src, args.model)
                res["error"] = None
            except Exception as e:  # recorded, never retried silently
                res = {"findings": [], "parsed": False, "raw": "", "seconds": None, "error": repr(e)[:300]}
            fp.write(json.dumps({"name": n, "reviewer": res}) + "\n")
            fp.flush()


if __name__ == "__main__":
    main()
