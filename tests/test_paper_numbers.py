"""Every number reported in the SecRank paper, recomputed from the result files.

Run from the repository root:

    python -m unittest tests.test_paper_numbers -v

The test reads only files under results/ and config/, so it needs neither
JasperGold nor the raw reports. Regenerate the result files first with reproduce.py if you have changed any
analysis code.
"""
import csv
import json
import os
import unittest
from math import comb

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def rows(rel):
    with open(os.path.join(ROOT, *rel.split("/")), encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def by_key(table, key):
    return {r[key]: r for r in table}


def ranks(values):
    """Average ranks (1-based), ties share the mean rank."""
    order = sorted(range(len(values)), key=lambda i: values[i])
    out = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        for k in range(i, j + 1):
            out[order[k]] = (i + j) / 2.0 + 1
        i = j + 1
    return out


def spearman(x, y):
    rx, ry = ranks(x), ranks(y)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    cov = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    vx = sum((a - mx) ** 2 for a in rx) ** 0.5
    vy = sum((b - my) ** 2 for b in ry) ** 0.5
    return cov / (vx * vy)


class Ranking(unittest.TestCase):
    """Ranking validation of the 68 baseline security assertions."""

    @classmethod
    def setUpClass(cls):
        aer = by_key(rows("results/aqrs/aer_per_assertion.csv"), "assertion")
        sapc = by_key(rows("results/aqrs/sapc_per_assertion.csv"), "assertion")
        cls.data = []
        for r in rows("results/tes/trigger_free/per_assertion.csv"):
            a = float(aer[r["assertion"]]["aer"])
            s = float(sapc[r["assertion"]]["sapc_contrib"])
            cls.data.append({"aer": a, "sapc": s, "aqs": (a + s) / 2,
                             "detects": int(r["n_detected"]) > 0})

    def test_68_assertions_25_detect(self):
        self.assertEqual(len(self.data), 68)
        self.assertEqual(sum(d["detects"] for d in self.data), 25)

    def test_top_and_bottom_ten(self):
        ordered = sorted(self.data, key=lambda d: -d["aqs"])
        cut = ordered[9]["aqs"]
        tied = [d for d in self.data if d["aqs"] == cut]
        above = [d for d in self.data if d["aqs"] > cut]
        # every choice among the tied assertions at the cut gives the same count
        self.assertTrue(all(not d["detects"] for d in tied))
        self.assertEqual(sum(d["detects"] for d in above), 8)
        self.assertEqual(sum(d["detects"] for d in ordered[-10:]), 0)

    def test_chance_of_eight_in_random_ten(self):
        p = sum(comb(25, k) * comb(43, 10 - k) for k in range(8, 11)) / comb(68, 10)
        self.assertAlmostEqual(p, 0.004, places=3)

    def test_spearman_aer_sapc(self):
        rho = spearman([d["aer"] for d in self.data], [d["sapc"] for d in self.data])
        self.assertAlmostEqual(rho, 0.11, places=2)


class GapReport(unittest.TestCase):
    """The gap report (Table III) and the gap closure after refinement (Results text)."""

    @classmethod
    def setUpClass(cls):
        table = [r for r in rows("results/aqrs_out/gap_closure.csv")
                 if r["set"].startswith("153 set")]
        cls.mod = by_key(table, "module")

    def test_table_one(self):
        expected = {  # module: (AER gaps, SAPC gaps, overlap, unique)
            "cf": (7, 102, 49, 60), "do": (1, 7, 0, 8), "eti": (2, 83, 0, 85),
            "mt": (1, 53, 0, 54), "csr": (3, 1, 0, 4), "ma": (2, 21, 7, 16),
            "ie": (10, 129, 48, 91), "ie_ex": (0, 0, 0, 0), "ru": (1, 2, 2, 1),
            "pmp": (0, 7, 0, 7), "total": (27, 405, 106, 326)}
        for m, exp in expected.items():
            r = self.mod[m]
            got = (int(r["aer_before"]), int(r["sapc_before"]),
                   int(r["overlap_before"]), int(r["unique_before"]))
            self.assertEqual(got, exp, m)

    def test_closure_after_refinement(self):
        t = self.mod["total"]
        self.assertEqual(int(t["aer_after_all"]), 14)
        self.assertEqual(int(t["sapc_after_all"]), 55)
        self.assertEqual(int(t["unique_after"]), 20)
        self.assertEqual(round(100 * (1 - 20 / 326)), 94)

    def test_set_aqs(self):
        nets = rows("results/aqrs/aer_unguarded.csv")
        n, guarded = len(nets), sum(r["guarded"] == "yes" for r in nets)
        self.assertEqual((n, guarded), (101, 74))
        pairs = [r for r in rows("results/aqrs/sapc_pairs.csv") if r["in_P_M"] == "1"]
        watched = sum(r["status"] == "watched" for r in pairs)
        self.assertEqual((len(pairs), watched), (1309, 904))
        before = (guarded / n + watched / len(pairs)) / 2
        t = self.mod["total"]
        after = ((n - int(t["aer_after_all"])) / n
                 + (len(pairs) - int(t["sapc_after_all"])) / len(pairs)) / 2
        self.assertEqual((round(before, 2), round(after, 2)), (0.71, 0.91))
        self.assertEqual(round(guarded / n, 2), 0.73)
        self.assertEqual(round((n - 14) / n, 2), 0.86)


class Sapc(unittest.TestCase):
    """SAPC pairs and per-module values (method, SAPC)."""

    def test_pairs(self):
        pairs = [r for r in rows("results/aqrs/sapc_pairs.csv") if r["in_P_M"] == "1"]
        self.assertEqual(sum(r["signal_kind"] == "input" for r in pairs), 58)
        self.assertEqual(sum(r["status"] == "blind_spot" for r in pairs), 405)
        into_req = [r for r in pairs if r["module"] == "ma"
                    and r["signal"] == "data_req_o" and r["status"] == "blind_spot"]
        self.assertEqual(len(into_req), 6)

    def test_module_values(self):
        per = {}
        for r in rows("results/aqrs/sapc_pairs.csv"):
            if r["in_P_M"] == "1":
                w, n = per.get(r["module"], (0, 0))
                per[r["module"]] = (w + (r["status"] == "watched"), n + 1)
        values = {m: w / n for m, (w, n) in per.items()}
        self.assertAlmostEqual(values["ma"], 0.553, places=3)
        self.assertAlmostEqual(min(values.values()), 0.162, places=3)
        self.assertEqual(max(values.values()), 1.0)


class Refinement(unittest.TestCase):
    """Refinement and Trojan detection (Table IV)."""

    def test_detection_per_step(self):
        t = by_key(rows("results/aqrs_out/tder.csv"), "category")
        self.assertEqual([int(t["ALL"][c]) for c in ("baseline", "baseline_gc", "plus_selected", "full")],
                         [12, 19, 31, 36])
        expected = {  # category: (baseline, +gap-closing, +interface, library)
            "Availability": (0, 1, 3, 4), "Covert": (3, 4, 5, 7), "DoS": (1, 2, 6, 6),
            "Integrity": (4, 5, 7, 7), "Leak": (1, 3, 5, 7), "Privilege": (3, 4, 5, 5)}
        for cat, exp in expected.items():
            got = tuple(int(t[cat][c]) for c in ("baseline", "baseline_gc", "plus_selected", "full"))
            self.assertEqual(got, exp, cat)

    def test_gap_closing_gate(self):
        gate = rows("results/ars/gapclose/gate.csv")
        self.assertEqual((len(gate), sum(r["kept"] == "1" for r in gate)), (78, 63))

    def test_interface_selection(self):
        outputs = rows("results/aqrs_out/gap_outputs.csv")
        status = [r["status"] for r in outputs]
        self.assertEqual(len(outputs), 165)
        self.assertEqual(len(outputs) - status.count("no_input_path"), 132)
        self.assertEqual(status.count("unobserved"), 91)
        sel = rows("results/aqrs_out/selection.csv")
        with_template = [r for r in sel if r["selected"] != "no template"]
        self.assertEqual(len(with_template), 11)
        names = set()
        for r in with_template:
            names.update(p.split("(")[0] for p in r["selected"].split(";"))
        self.assertEqual(len(names), 22)

    def test_hit_rate_and_library_size(self):
        h = by_key(rows("results/aqrs_out/hit_rate.csv"), "set")
        ours, lib = h["SecRank refinement"], h["Exhaustive library"]
        self.assertEqual((int(ours["added"]), int(ours["firing"])), (85, 54))
        self.assertEqual((int(lib["added"]), int(lib["firing"])), (3853, 36))
        self.assertEqual(round(3853 / 85), 45)
        self.assertEqual(round((68 + 3853) / (68 + 85)), 26)


if __name__ == "__main__":
    unittest.main()
