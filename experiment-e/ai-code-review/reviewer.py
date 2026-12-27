"""AI reviewer: an open-weight code model served locally by Ollama, with fixed prompts.

Two variants are defined before any calibration or test program is read:
  R1  the reply is constrained to the findings JSON schema from its first token
  R2  the model first reasons in free text, then ends with FINDINGS: and the same JSON object
R1 was written before feasibility. R2 was added after feasibility on the excluded bucket showed R1
returning an empty list for 96% of programs; it was written before R2 was run on any program.
One variant is chosen on the calibration split by the rule in PROTOCOL.md.

Decoding is greedy (temperature 0) with a fixed seed. A reply that cannot be parsed counts as no
findings and is reported.

  python reviewer.py --variant R1 --src-dir DIR --names FILE --out OUT.jsonl --model qwen2.5-coder:7b [--shard i --nshards n]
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

R2_INSTRUCTIONS = INSTRUCTIONS.replace(
    "If there are no such defects, return an empty list.\n",
    "Work through the program step by step before answering. For every array or buffer access, every pointer "
    "dereference, every call to malloc, calloc, realloc or free, and every scanf, gets, strcpy, strcat, sprintf "
    "or memcpy, state briefly whether it is safe for all inputs and why.\n"
    "Then write a final line that starts with FINDINGS: followed by one JSON object of the form "
    '{"findings": [{"line": <int>, "category": "<category>", "reason": "<short reason>"}]}. '
    'If there are no such defects, write FINDINGS: {"findings": []}.\n')
R2_OPTIONS = {"temperature": 0, "seed": 7, "num_ctx": 8192, "num_predict": 2048, "top_k": 1}

VARIANTS = {
    "R1": {"instructions": INSTRUCTIONS, "options": OPTIONS, "format": SCHEMA},
    "R2": {"instructions": R2_INSTRUCTIONS, "options": R2_OPTIONS, "format": None},
}

CATEGORY = {"out_of_bounds": "BND", "null_dereference": "NULL", "invalid_pointer": "PTR",
            "unchecked_allocation": "ALLOC"}

MAX_CHARS = 24000


def prompt_fingerprint(variant: str = "R1") -> str:
    v = VARIANTS[variant]
    blob = json.dumps({"system": SYSTEM, "instructions": v["instructions"], "schema": SCHEMA,
                       "format": v["format"], "options": v["options"]}, sort_keys=True)
    if variant == "R1":  # R1's fingerprint is unchanged from feasibility (113f1e11...)
        blob = json.dumps({"system": SYSTEM, "instructions": INSTRUCTIONS, "schema": SCHEMA,
                           "options": OPTIONS}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def extract_final_json(text: str) -> str:
    """R2: the JSON object after the last FINDINGS: marker; failing that, the last object holding findings."""
    i = text.rfind("FINDINGS:")
    dec = json.JSONDecoder()
    if i >= 0:
        j = text.find("{", i)
        if j >= 0:
            try:
                obj, _ = dec.raw_decode(text[j:])
                return json.dumps(obj)
            except json.JSONDecodeError:
                pass
    k = text.rfind('{"findings"')
    if k >= 0:
        try:
            obj, _ = dec.raw_decode(text[k:])
            return json.dumps(obj)
        except json.JSONDecodeError:
            pass
    return text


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


def review(source: str, model: str, variant: str = "R1") -> dict:
    v = VARIANTS[variant]
    body = {
        "model": model,
        "stream": False,
        "options": v["options"],
        "messages": [{"role": "system", "content": SYSTEM},
                     {"role": "user", "content": v["instructions"] + numbered(source)}],
    }
    if v["format"] is not None:
        body["format"] = v["format"]
    req = urllib.request.Request(OLLAMA + "/api/chat", data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    t0 = time.monotonic()
    with urllib.request.urlopen(req, timeout=900) as r:
        resp = json.load(r)
    text = resp.get("message", {}).get("content", "")
    findings, ok = parse_reply(text if variant == "R1" else extract_final_json(text))
    return {"variant": variant, "findings": findings, "parsed": ok, "raw": text[-6000:],
            "seconds": round(time.monotonic() - t0, 2),
            "prompt_tokens": resp.get("prompt_eval_count"), "output_tokens": resp.get("eval_count")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src-dir", required=True)
    ap.add_argument("--names", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--variant", choices=sorted(VARIANTS), default="R1")
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--nshards", type=int, default=1)
    args = ap.parse_args()
    names = [n.strip() for n in Path(args.names).read_text().splitlines() if n.strip()]
    names = names[args.shard::args.nshards]
    with open(args.out, "w") as fp:
        for n in names:
            src = (Path(args.src_dir) / n).read_text(errors="replace")
            try:
                res = review(src, args.model, args.variant)
                res["error"] = None
            except Exception as e:  # recorded, never retried silently
                res = {"findings": [], "parsed": False, "raw": "", "seconds": None, "error": repr(e)[:300]}
            fp.write(json.dumps({"name": n, "reviewer": res}) + "\n")
            fp.flush()


if __name__ == "__main__":
    main()
