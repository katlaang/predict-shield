import gzip
import io
import os
import random
import tempfile
import unittest

import numpy as np
import pandas as pd

import lanl_eval
import lanl_features


def ev(t, user, src, dst, ok="Success", auth="Kerberos", logon="Network"):
    return f"{t},{user},{user},{src},{dst},{auth},{logon},LogOn,{ok}\n"


class Features(unittest.TestCase):
    def run_lines(self, lines):
        out = io.StringIO()
        ex = lanl_features.Extractor(out)
        for l in lines:
            if not ex.event(l):
                break
        ex.close()
        return pd.read_csv(io.StringIO(out.getvalue()))

    def test_novelty_history_and_eligibility(self):
        lines = [ev(10, "U1@DOM1", "C1", "C2"), ev(20, "U1@DOM1", "C1", "C2"), ev(30, "C5$@DOM1", "C5", "C2"),
                 ev(86400 + 5, "U1@DOM1", "C1", "C2"), ev(86400 + 6, "U1@DOM1", "C1", "C3", ok="Fail")]
        df = self.run_lines(lines)
        self.assertEqual(list(df["user"]), ["U1@DOM1", "U1@DOM1"])
        d1, d2 = df.iloc[0], df.iloc[1]
        self.assertEqual((d1.n_events, d1.new_user_dst, d1.new_user_src, d1.new_src_dst), (2, 1, 1, 1))
        self.assertEqual((d2.n_events, d2.n_fail, d2.new_user_dst, d2.new_user_src, d2.new_src_dst), (2, 1, 1, 0, 1))
        self.assertEqual((d1.days_active_before, d2.days_active_before), (0, 1))
        self.assertAlmostEqual(d2.dst_ratio_hist, 2 / (1 + 1))

    def test_stops_after_day_30(self):
        df = self.run_lines([ev(1, "U1@DOM1", "C1", "C2"), ev(30 * 86400 + 1, "U1@DOM1", "C1", "C2"),
                             ev(2, "U2@DOM1", "C1", "C2")])
        self.assertEqual(len(df), 1)

    def test_rarity_uses_only_earlier_events(self):
        df = self.run_lines([ev(1, "U1@DOM1", "C1", "C2"), ev(2, "U2@DOM1", "C1", "C2", auth="NTLM")])
        r = dict(zip(df.user, df.max_rarity))
        self.assertAlmostEqual(r["U1@DOM1"], 0.0)
        self.assertAlmostEqual(r["U2@DOM1"], -np.log(1 / 2), places=5)


class Eval(unittest.TestCase):
    def test_top_k_is_per_day_with_fixed_ties(self):
        e = pd.DataFrame({"day": [1, 1, 1, 2, 2], "user": ["a", "b", "c", "a", "b"]})
        f = lanl_eval.flag_top_k(e, np.array([5, 5, 1, 0, 9.0]), 1)
        self.assertEqual(f.sum(), 2)
        self.assertTrue(f[4])
        self.assertTrue(f[0] or f[1])
        self.assertTrue((lanl_eval.flag_top_k(e, np.array([5, 5, 1, 0, 9.0]), 1) == f).all())

    def test_labels_respect_window(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "rt.gz")
            with gzip.open(p, "wt") as fp:
                fp.write("100,U1@DOM1,C1,C2\n200,U1@DOM1,C1,C3\n" + f"{13 * 86400 + 1},U2@DOM1,C1,C2\n")
            lab = lanl_eval.load_labels(p, 12)
            self.assertEqual(lab.to_dict("records"), [{"day": 1, "user": "U1@DOM1", "events": 2}])

    def test_recall_and_bootstrap(self):
        pos = pd.DataFrame({"day": [1, 1, 2], "user": ["a", "b", "zz"], "events": [3, 1, 2]})
        e = pd.DataFrame({"day": [1, 1, 2], "user": ["a", "b", "c"]})
        t = lanl_eval.recall_table(pos, e, {"M0": np.array([True, False, False]), "M1": np.array([False, False, True]),
                                            "M2": np.array([True, True, False]), "M3": np.array([True, True, True])})
        self.assertEqual(int(t["matched"].sum()), 2)        # zz has no feature row: a miss for every method
        self.assertAlmostEqual(t["M3"].mean(), 2 / 3)
        d = lanl_eval.cluster_boot(t, "M3", "M0", boot=200)
        self.assertTrue((d >= 0).all())

    def test_end_to_end_synthetic(self):
        rng = random.Random(1)
        lines, rt = [], []
        for day in range(1, 31):
            for u in range(40):
                for _ in range(rng.randint(3, 8)):
                    t = (day - 1) * 86400 + rng.randint(1, 86000)
                    lines.append((t, ev(t, f"U{u}@DOM1", f"C{u}", f"C{rng.randint(100, 104)}")))
            if day in (5, 11, 15, 20):
                for j in range(6):
                    t = (day - 1) * 86400 + 40000 + j
                    lines.append((t, ev(t, "U7@DOM1", "C7", f"C{900 + day * 10 + j}")))
                    rt.append(f"{t},U7@DOM1,C7,C{900 + day * 10 + j}\n")
        lines.sort()
        with tempfile.TemporaryDirectory() as td:
            fpath, rpath = os.path.join(td, "f.csv"), os.path.join(td, "rt.gz")
            with open(fpath, "w") as out:
                ex = lanl_features.Extractor(out)
                for _, l in lines:
                    ex.event(l)
                ex.close()
            with gzip.open(rpath, "wt") as fp:
                fp.writelines(sorted(rt))
            dev = lanl_eval.run("dev", fpath, rpath)
            self.assertEqual(dev["positive_user_days"], 1)
            self.assertEqual(dev["recall"][10]["M0"]["user_days"], 1.0)
            test = lanl_eval.run("test", fpath, rpath)
            self.assertEqual(test["positive_user_days"], 2)
            self.assertIn("H1", test["hypotheses"])


if __name__ == "__main__":
    unittest.main()
