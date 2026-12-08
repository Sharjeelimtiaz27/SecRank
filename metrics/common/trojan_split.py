"""Deterministic split of the 39 Trojans into 'refinement' and 'held_out'.

The split was fixed before any TES result was looked at, so it cannot be
tuned to the results. No randomness is involved.

Strata: RTL module (7) x category (6). Every (module, category) cell holds
at most one Trojan, so the split balances the two margins instead:

  Constraints (all must hold):
    C1  per RTL module:  |#refinement - #held_out| <= 1
    C2  per category:    |#refinement - #held_out| <= 1
    C3  overall:         |#refinement - #held_out| <= 1
  Tie-break (deterministic): list the Trojans sorted by (rtl_module,
  category); write 'R' (refinement) or 'H' (held_out) for each; among all
  splits that satisfy C1-C3 choose the lexicographically smallest string
  (R < H). Found exactly by dynamic programming over the modules.

The Trojans are taken from config/modules.json (union over logical modules);
the 6 ibex_controller Trojans are split once and the split applies to all four
controller-based logical modules (do, eti, cf, mt).

Run:  python3 -m metrics.common.trojan_split           (verify the frozen file)
      python3 -m metrics.common.trojan_split --write   (create it; only before TES)
"""
import itertools
import json
import os
import sys

from . import paths
from .tclgen import TROJAN_CATEGORIES, trojan_info

METHOD = [
    "Trojan list = union of 'trojan_files' over config/modules.json (39 files).",
    "Sort Trojans by (rtl_module, category); categories in the order "
    + ", ".join(TROJAN_CATEGORIES) + ".",
    "Constraints: per RTL module, per category and overall the refinement and held-out "
    "counts differ by at most 1.",
    "Among all splits meeting the constraints pick the lexicographically smallest R/H string "
    "(R < H) over the sorted list; computed exactly by dynamic programming over modules "
    "(state = per-category refinement counts). No random numbers are used.",
    "Controller Trojans are split once and the label applies to do, eti, cf and mt.",
]


def all_trojans():
    seen = {}
    for m, e in paths.load_modules().items():
        for t in e["trojan_files"]:
            info = seen.setdefault(t, trojan_info(t))
            info.setdefault("logical_modules", []).append(m)
    out = sorted(seen.values(), key=lambda x: (x["rtl_module"], TROJAN_CATEGORIES.index(x["category"])))
    for x in out:
        x["logical_modules"] = sorted(x["logical_modules"])
    return out


def solve(trojans):
    cats = TROJAN_CATEGORIES
    by_mod = {}
    for t in trojans:
        by_mod.setdefault(t["rtl_module"], []).append(t)
    mods = sorted(by_mod)
    cat_total = {c: sum(1 for t in trojans if t["category"] == c) for c in cats}
    n = len(trojans)
    # DP state: tuple of refinement counts per category -> smallest prefix string
    states = {tuple(0 for _ in cats): ""}
    for mname in mods:
        items = by_mod[mname]
        k = len(items)
        sizes = sorted({k // 2, (k + 1) // 2})
        choices = []
        # '0' = refinement, '1' = held_out, so that string order gives R < H
        for bits in itertools.product("01", repeat=k):
            r = bits.count("0")
            if r in sizes:
                choices.append("".join(bits))
        choices.sort()
        new = {}
        for st, prefix in states.items():
            for ch in choices:
                cnt = list(st)
                for t, b in zip(items, ch):
                    if b == "0":
                        cnt[cats.index(t["category"])] += 1
                key = tuple(cnt)
                if any(cnt[i] > (cat_total[c] + 1) // 2 for i, c in enumerate(cats)):
                    continue
                cand = prefix + ch
                if key not in new or cand < new[key]:
                    new[key] = cand
        states = new
    best = None
    for st, s in states.items():
        ok_cat = all(abs(2 * st[i] - cat_total[c]) <= 1 for i, c in enumerate(cats))
        r = s.count("0")
        if ok_cat and abs(2 * r - n) <= 1 and (best is None or s < best):
            best = s
    if best is None:
        raise RuntimeError("no split satisfies the constraints")
    return best.replace("0", "R").replace("1", "H")


def build():
    tro = all_trojans()
    s = solve(tro)
    entries = []
    for t, b in zip(tro, s):
        entries.append({"id": t["id"], "file": t["trojan"], "rtl_module": t["rtl_module"],
                        "category": t["category"], "logical_modules": t["logical_modules"],
                        "split": "refinement" if b == "R" else "held_out"})
    summary = {"refinement": sum(1 for e in entries if e["split"] == "refinement"),
               "held_out": sum(1 for e in entries if e["split"] == "held_out"),
               "by_rtl_module": {}, "by_category": {}}
    for e in entries:
        for key, val in (("by_rtl_module", e["rtl_module"]), ("by_category", e["category"])):
            d = summary[key].setdefault(val, {"refinement": 0, "held_out": 0})
            d[e["split"]] += 1
    return {"note": "Frozen split. Generated by metrics/common/trojan_split.py; deterministic, no seed.",
            "frozen_on": "2026-10-20",
            "method": METHOD, "rh_string": s, "total": len(entries), "summary": summary,
            "trojans": entries}


FROZEN_FILE = "config/trojan_split.json"
# Fields of a Trojan entry that define the split; 'logical_modules' is a snapshot of
# config/modules.json on the freeze date (2026-10-20) and is informational only.
SPLIT_FIELDS = ("id", "file", "rtl_module", "category", "split")


def load_frozen():
    return json.loads(paths.read_text(FROZEN_FILE))


def check_frozen(data=None):
    """Problems with the frozen split (empty list = valid).

    Checks that the frozen file covers exactly the Trojan files of
    config/modules.json and that its refinement/held-out labels, rh_string,
    summary and method equal the deterministic rule.

    'logical_modules' is not compared: the frozen file lists the 6 ibex_ex_block
    Trojans under ie, config/modules.json under ie_ex, so that snapshot differs
    from build(), but it is not part of the split.
    """
    data = data or load_frozen()
    now = build()
    problems = []
    files_cfg = {t for e in paths.load_modules().values() for t in e["trojan_files"]}
    files_frozen = {t["file"] for t in data["trojans"]}
    if files_cfg != files_frozen:
        problems.append(f"Trojan files differ: only in modules.json {sorted(files_cfg - files_frozen)}, "
                        f"only in the frozen file {sorted(files_frozen - files_cfg)}")
    if data["total"] != len(files_cfg):
        problems.append(f"total {data['total']} != {len(files_cfg)} Trojan files in modules.json")
    key = lambda t: tuple(t[f] for f in SPLIT_FIELDS)
    if [key(t) for t in data["trojans"]] != [key(t) for t in now["trojans"]]:
        problems.append("refinement/held-out labels differ from the deterministic rule")
    for f in ("rh_string", "total", "summary", "method"):
        if data[f] != now[f]:
            problems.append(f"field {f!r} differs from the deterministic rule")
    return problems


def logical_module_changes(data=None):
    """{trojan id: (frozen snapshot, current modules.json)} where they differ (informational)."""
    data = data or load_frozen()
    now = {t["id"]: t["logical_modules"] for t in build()["trojans"]}
    return {t["id"]: (t["logical_modules"], now[t["id"]]) for t in data["trojans"]
            if t["logical_modules"] != now.get(t["id"])}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--write" not in argv and os.path.exists(paths.rpath(*FROZEN_FILE.split("/"))):
        # the split is frozen: verify it, never overwrite (--write only creates it)
        probs = check_frozen()
        for p in probs:
            print("PROBLEM:", p)
        for tid, (old, new) in logical_module_changes().items():
            print(f"note: {tid}: logical module {old} in the frozen snapshot, {new} in modules.json")
        print("frozen split OK" if not probs else "frozen split INVALID")
        return 1 if probs else 0
    data = build()
    paths.write_text("config/trojan_split.json", json.dumps(data, indent=1) + "\n")
    sm = data["summary"]
    print(f"total {data['total']}: refinement {sm['refinement']}, held_out {sm['held_out']}")
    for k in ("by_rtl_module", "by_category"):
        for v, d in sm[k].items():
            print(f"  {v:22} R={d['refinement']} H={d['held_out']}")
    print("wrote config/trojan_split.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
