import unittest

import common
import evaluate
import oracle
import reviewer
import static_tools

CE = """
[Counterexample]

State 3  thread 0
----------------------------------------------------
  argv[4] = 0

State 4 file prog.c line 22 column 5 function main thread 0
----------------------------------------------------
  command = 0

State 8 file string.c line 78 column 3 function strlen thread 0
----------------------------------------------------
Violated property:
  file string.c line 78 column 3 function strlen
  dereference failure: invalid pointer

[Counterexample]

State 10 file prog.c line 68 column 17 function main thread 0
----------------------------------------------------
Violated property:
  file prog.c line 68 column 17 function main
  array bounds violated: array `buf' upper bound

[Counterexample]

State 3  thread 0
----------------------------------------------------
Violated property:
  file stdlib.c line 197 column 1 function atoi
  dereference failure: NULL pointer

VERIFICATION FAILED

Bug found (k = 1)
"""

PROVED = """Checking base case, k = 1
VERIFICATION SUCCESSFUL
Checking forward condition, k = 1
VERIFICATION SUCCESSFUL
Solution found by the forward condition; all states are reachable (k = 1)
"""


class Oracle(unittest.TestCase):
    def test_parse_counterexamples(self):
        r = oracle.parse(CE, "prog.c")
        self.assertEqual(r["status"], "FAILED")
        self.assertEqual([(v["line"], v["category"], v["via_library"]) for v in r["violations"]],
                         [(22, "PTR", True), (68, "BND", False), (None, "NULL", True)])

    def test_proof_requires_forward_condition(self):
        self.assertEqual(oracle.parse(PROVED, "p.c")["status"], "PROVED")
        self.assertEqual(oracle.parse("VERIFICATION SUCCESSFUL\n", "p.c")["status"], "NONE")
        self.assertEqual(oracle.parse("VERIFICATION UNKNOWN\n", "p.c")["status"], "UNKNOWN")

    def test_label(self):
        a = oracle.parse(CE, "prog.c")
        self.assertEqual(oracle.label(a, None), "FLAWED")
        self.assertEqual(oracle.label(oracle.parse(PROVED, "p.c"), None), "SAFE")
        only_unlocated = {"status": "FAILED", "violations": [{"line": None, "category": "NULL"}]}
        self.assertEqual(oracle.label(only_unlocated, None), "UNDECIDED")

    def test_alloc_sites(self):
        a = {"violations": [{"line": 10, "category": "BND"}]}
        b = {"violations": [{"line": 10, "category": "NULL"}, {"line": 30, "category": "NULL"},
                            {"line": 40, "category": "BND"}]}
        self.assertEqual(oracle.unchecked_allocation_sites(a, b), [30])

    def test_categories(self):
        c = common.esbmc_category
        self.assertEqual(c("dereference failure: NULL pointer"), "NULL")
        self.assertEqual(c("dereference failure: array bounds violated"), "BND")
        self.assertEqual(c("buffer overflow on scanf"), "BND")
        self.assertEqual(c("dereference failure: invalidated dynamic object"), "PTR")
        self.assertEqual(c("dereference failure: forgotten memory: dynamic_1_value"), "LEAK")
        self.assertEqual(c("division by zero"), "DIV")
        self.assertEqual(c("arithmetic overflow on add"), "OVF")


class Sampling(unittest.TestCase):
    def test_splits_are_disjoint_and_deterministic(self):
        names = [f"{m}-{i}.c" for m in common.GEN_MODELS for i in range(300)]
        a = common.sampling_order(names, "test", "s")
        b = common.sampling_order(list(reversed(names)), "test", "s")
        self.assertEqual(a, b)
        cal = set(common.take(common.sampling_order(names, "calibration", "s"), 0, 50))
        test = set(common.take(a, 0, 50))
        self.assertFalse(cal & test)
        self.assertTrue(all(common.split_of(n) == "test" for n in test))
        self.assertTrue(all(common.bucket(n) != 99 for n in cal | test))


def prog(label, a_lines, alloc=()):
    return {"name": "x", "label": label,
            "A": {"bodiless": [], "violations": [{"line": l, "category": "BND"} for l in a_lines]},
            "B": None, "alloc_sites": list(alloc)}


def st(**tools):
    return {"tools": {t: {"findings": [{"line": l, "category": c} for l, c in tools.get(t, [])]}
                      for t in evaluate.STATIC}}


class Scoring(unittest.TestCase):
    def test_window_and_neutral(self):
        o = {"f1": prog("FLAWED", [10, 50]), "s1": prog("SAFE", [], alloc=[20])}
        s = {"f1": st(cppcheck=[(12, "BND"), (90, "NULL")]),
             "s1": st(cppcheck=[(21, "NULL")], gcc=[(5, "PTR")], semgrep=[(7, "OTHER")])}
        flawed, safe = evaluate.tables(o, s, None, ["cppcheck", "gcc", "semgrep", "static_union"])
        self.assertEqual(flawed[0]["cppcheck"], 1)
        self.assertEqual(flawed[0]["n"], 2)
        self.assertEqual(safe[0]["cppcheck"], 0)   # neutral unchecked-allocation line
        self.assertEqual(safe[0]["gcc"], 1)
        self.assertEqual(safe[0]["semgrep"], 0)    # OTHER is not scored
        self.assertEqual(safe[0]["static_union"], 1)

    def test_reviewer_union_and_bootstrap(self):
        o = {"f1": prog("FLAWED", [10]), "f2": prog("FLAWED", [5]), "s1": prog("SAFE", [])}
        s = {"f1": st(cppcheck=[(10, "BND")]), "f2": st(), "s1": st()}
        r = {"f1": {"reviewer": {"findings": []}}, "f2": {"reviewer": {"findings": [{"line": 6, "category": "BND"}]}},
             "s1": {"reviewer": {"findings": [{"line": 1, "category": "NULL"}]}}}
        flawed, safe = evaluate.tables(o, s, r, ["cppcheck", "reviewer", "reviewer_plus_baseline"], baseline="cppcheck")
        self.assertEqual(evaluate.point(flawed, safe, "reviewer_plus_baseline"), (1.0, 1.0))
        rd, fd = evaluate.boot_diffs(flawed, safe, "reviewer", "cppcheck", boot=50)
        self.assertEqual(len(rd), 50)
        self.assertTrue((fd == 1.0).all())

    def test_baseline_selection_tie_order(self):
        flawed = [{"n": 1, **{c: 1 for c in evaluate.CANDIDATES}}]
        safe = [{**{c: 0 for c in evaluate.CANDIDATES}}]
        self.assertEqual(evaluate.select_baseline(flawed, safe)[0], "cppcheck")


class Reviewer(unittest.TestCase):
    def test_parse(self):
        f, ok = reviewer.parse_reply('{"findings":[{"line":3,"category":"out_of_bounds","reason":"x"},'
                                     '{"line":"4","category":"unchecked_allocation","reason":"y"}]}')
        self.assertTrue(ok)
        self.assertEqual([(x["line"], x["category"]) for x in f], [(3, "BND"), (4, "ALLOC")])
        self.assertEqual(reviewer.parse_reply("not json"), ([], False))

    def test_fingerprint_is_stable(self):
        self.assertEqual(reviewer.prompt_fingerprint(), reviewer.prompt_fingerprint())
        self.assertEqual(len(reviewer.prompt_fingerprint()), 64)


class Eligibility(unittest.TestCase):
    def test_allowlist(self):
        ok = {"A": {"bodiless": ["perror", "sleep"]}, "B": {"bodiless": ["close"]}}
        bad = {"A": {"bodiless": ["perror"]}, "B": {"bodiless": ["readdir"]}}
        self.assertTrue(common.eligible(ok))
        self.assertFalse(common.eligible(bad))
        self.assertFalse(common.eligible({"A": {"bodiless": ["gethostbyname"]}, "B": None}))

    def test_ineligible_programs_are_not_scored(self):
        o = {"f1": prog("FLAWED", [10])}
        o["f1"]["A"]["bodiless"] = ["mmap"]
        s = {"f1": st(cppcheck=[(10, "BND")])}
        self.assertEqual(evaluate.tables(o, s, None, ["cppcheck"]), ([], []))


class ReviewerVariants(unittest.TestCase):
    def test_r1_fingerprint_unchanged_since_feasibility(self):
        self.assertEqual(reviewer.prompt_fingerprint("R1"),
                         "113f1e11deb5a762a35282097ecfc0ce1687114571a84df690dffa3e317ad4ae")
        self.assertNotEqual(reviewer.prompt_fingerprint("R2"), reviewer.prompt_fingerprint("R1"))

    def test_r2_extraction(self):
        t = 'reasoning {"x": 1}\nFINDINGS: {"findings": [{"line": 9, "category": "invalid_pointer", "reason": "uaf"}]}'
        f, ok = reviewer.parse_reply(reviewer.extract_final_json(t))
        self.assertTrue(ok)
        self.assertEqual(f[0]["category"], "PTR")
        self.assertFalse(reviewer.parse_reply(reviewer.extract_final_json("no answer"))[1])

    def test_reviewer_selection_ties_to_r1(self):
        o = {"f1": prog("FLAWED", [10]), "s1": prog("SAFE", [])}
        s = {"f1": st(), "s1": st()}
        same = {"f1": {"reviewer": {"findings": [{"line": 10, "category": "BND"}], "parsed": True}},
                "s1": {"reviewer": {"findings": [], "parsed": True}}}
        self.assertEqual(evaluate.select_reviewer(o, s, same, same)[0], "R1")


class StaticMapping(unittest.TestCase):
    def test_lookup(self):
        self.assertEqual(static_tools._lookup(static_tools.CPPCHECK, "arrayIndexOutOfBounds"), "BND")
        self.assertEqual(static_tools._lookup(static_tools.GCC, "-Wanalyzer-possible-null-dereference"), "ALLOC")
        self.assertEqual(static_tools._lookup(static_tools.CLANG, "security.insecureAPI.DeprecatedOrUnsafeBufferHandling"), "OTHER")


if __name__ == "__main__":
    unittest.main()
