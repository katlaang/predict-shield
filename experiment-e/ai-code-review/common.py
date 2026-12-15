"""Shared definitions for the AI code review study: splits, sampling order and flaw categories.

Programs are never compiled or executed in this study. Every tool reads source text only;
ESBMC reasons about the program symbolically.
"""
from __future__ import annotations

import hashlib
import re

GEN_MODELS = (
    "codellama_13b", "falcon180b", "falcon2-11B", "gemini_pro", "gemma7b",
    "gpt35", "gpt4o_mini", "llama2-13B", "mistral_7b",
)

# Memory-safety categories scored in the primary analysis.
MEM = ("BND", "NULL", "PTR")
# Categories recorded but outside the primary analysis.
SECONDARY = ("ALLOC", "LEAK", "OVF", "DIV", "OTHER")

LINE_WINDOW = 3

# Eligibility. ESBMC replaces a library function it has no body for with an unconstrained result.
# For a function that returns a pointer or writes memory through a pointer argument, that can create
# counterexamples no real execution has. A program is eligible only if every bodiless function ESBMC
# reports is on this list of functions that return no pointer and write no program memory.
ALLOWED_BODILESS = frozenset({
    "perror", "srand", "srandom", "sleep", "usleep", "close", "listen", "fork", "getpid", "getppid",
    "clock", "sysconf", "unlink", "access", "socket", "bind", "connect", "send", "sendto", "write",
    "open", "chmod", "chown", "chdir", "mkdir", "rmdir", "kill", "system", "setsockopt", "shutdown",
    "alarm", "umask", "dup", "dup2", "execvp", "execlp", "execl", "execv", "execve", "isatty",
    "fsync", "rename", "link", "symlink", "remove", "putchar", "puts", "fputs", "fputc", "fflush",
})


def bucket(name: str) -> int:
    return int(hashlib.sha256(name.encode()).hexdigest(), 16) % 100


def split_of(name: str) -> str:
    b = bucket(name)
    if b == 99:
        return "feasibility"
    if b < 20:
        return "calibration"
    return "test"


def gen_model(name: str) -> str:
    return name.rsplit("-", 1)[0]


def sampling_order(names, split: str, seed: str) -> dict[str, list[str]]:
    """Per generating model, the split's programs in a fixed pseudo-random order."""
    out = {m: [] for m in GEN_MODELS}
    for n in names:
        if split_of(n) == split and gen_model(n) in out:
            out[gen_model(n)].append(n)
    for m in out:
        out[m].sort(key=lambda n: hashlib.sha256(f"{seed}:{n}".encode()).hexdigest())
    return out


def take(order: dict[str, list[str]], start: int, per_model: int) -> list[str]:
    picked = []
    for m in GEN_MODELS:
        picked.extend(order[m][start:start + per_model])
    return picked


def esbmc_category(text: str) -> str:
    t = text.lower()
    if "memory leak" in t or "forgotten memory" in t:
        return "LEAK"
    if "division by zero" in t:
        return "DIV"
    if "arithmetic overflow" in t or re.search(r"overflow on (add|sub|mul|neg|shl|div|typecast)", t):
        return "OVF"
    if "null pointer" in t:
        return "NULL"
    if ("bounds" in t or "buffer overflow" in t or "out of bounds" in t
            or "access to object out of" in t):
        return "BND"
    if ("invalid pointer" in t or "invalidated dynamic object" in t or "free" in t
            or "dynamic object" in t or "invalid object" in t):
        return "PTR"
    return "OTHER"


def eligible(oracle_record: dict) -> bool:
    runs = [oracle_record["A"]] + ([oracle_record["B"]] if oracle_record.get("B") else [])
    return all(set(r["bodiless"]) <= ALLOWED_BODILESS for r in runs)


def numbered(source: str) -> str:
    return "\n".join(f"{i:4d}| {line}" for i, line in enumerate(source.splitlines(), 1))
