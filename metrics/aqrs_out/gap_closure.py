"""Gap closure and set AQS of the 153-assertion refined set (gap report, Table II, and gap closure, Table IV).

    py -3 -m metrics.aqrs_out.gap_closure [--aer results/aqrs/aer_unguarded.csv]
        -> results/aqrs_out/gap_closure.csv

The 153 set = 68 baseline + 63 kept gap-closing (gc) + the 22 spec properties selected by the
interface (SAPC-out) step (results/aqrs_out/selection.csv).

Gaps before refinement
  AER   cone nets with guarded != yes in the AER gap list (--aer, metrics.aer.score)
  SAPC  P_M pairs with status blind_spot in results/aqrs/sapc_pairs.csv
Closure rules
  SAPC  pair (i, s) closed by spec  iff some selected spec property, proven on the clean base
        session, has a cex in the cut session of s (metrics.ars.gapclose_targets.closed_pairs).
  AER   net n closed by spec        iff some selected spec property has n in its cone and a cex
        in the stopat-n run (results/raw/aqrs_refined_aer).
  gc    the same two rules for the kept gc properties (metrics.aqrs_gapclose.analyze).
Unique gaps merge the two lists: a SAPC pair whose security signal is also an AER-unguarded net
of the module is counted once.
Set metrics:
  set AER  = guarded cone nets / all cone nets
  set SAPC = watched P_M pairs / all P_M pairs
  set AQS  = (set AER + set SAPC) / 2
The first block of rows credits all 33 kept spec properties (a sanity reference); the
"153 set" block is the reported one.
"""
import argparse
import csv
import os
import re
import sys

from metrics.aqrs_gapclose import analyze as GA
from metrics.aqrs_refined import analyze as AN
from metrics.ars import gapclose_targets as GT

MODS = GA.MODS
AER_GAPS = "results/aqrs/aer_unguarded.csv"
OUT = "results/aqrs_out/gap_closure.csv"


def selected_spec():
    names = set()
    for r in AN.rd("results/aqrs_out/selection.csv"):
        names.update(re.findall(r"(spec_[A-Za-z0-9_]+)\(", r["selected"]))
    return names


def spec_sapc_closed(allowed):
    def status(text):
        return {p: v for p, v in AN.spec_status(text).items() if allowed is None or p in allowed}
    out = {m: set() for m in MODS}
    for (m, i, s) in GT.closed_pairs(status=status):
        out[m].add((i, s))
    return out


def spec_aer_closed(allowed, unguarded):
    out = {m: set() for m in MODS}
    for m in MODS:
        cones = AN.read(os.path.join(AN.RAW_A, m, "%s_cones.txt" % m))
        if cones is None:
            continue
        for ln in cones.splitlines():
            p = ln.split()
            if len(p) < 4 or p[0] != "CONE":
                continue
            ident = p[2].split(".")[-1]
            if allowed is not None and ident not in allowed:
                continue
            for n in p[4:]:
                if n.endswith("_i"):
                    continue
                f = os.path.join(AN.RAW_A, m, "aer__%s.txt" % re.sub(r"[^A-Za-z0-9_]", "_", n))
                if AN.spec_status(AN.read(f)).get(ident) == "cex" and GA.norm(n) in unguarded[m]:
                    out[m].add(GA.norm(n))
    return out


def gc_closures():
    raw_ok = {m: GA.sapc_raw_ok(m) for m in GA.SAPC_RERUN}
    gc_s = GA.sapc_closed(raw_ok)
    runs = {run: GA.aer_guarded(run) for run in sorted(set(GA.AER_RUN_OF.values()))}
    gc_a = {}
    for m in MODS:
        res = runs.get(GA.AER_RUN_OF.get(m))
        gc_a[m] = set().union(*res[0].values()) if res and res[0] else set()
    return gc_s, gc_a


def evaluate(label, allowed, blind, unguarded, gc_s, gc_a):
    sp_s = spec_sapc_closed(allowed)
    sp_a = spec_aer_closed(allowed, unguarded)
    rows = []
    for m in MODS:
        s_spec = blind[m] - sp_s[m]
        a_spec = unguarded[m] - sp_a[m]
        a_all, s_all = a_spec - gc_a[m], s_spec - gc_s[m]
        ov_b = sum(1 for (_i, s) in blind[m] if s in unguarded[m])
        ov_a = sum(1 for (_i, s) in s_all if s in a_all)
        rows.append({"set": label, "module": m,
                     "aer_before": len(unguarded[m]), "aer_after_spec": len(a_spec),
                     "aer_after_all": len(a_all),
                     "sapc_before": len(blind[m]), "sapc_after_spec": len(s_spec),
                     "sapc_after_all": len(s_all),
                     "overlap_before": ov_b, "unique_before": len(unguarded[m]) + len(blind[m]) - ov_b,
                     "overlap_after": ov_a, "unique_after": len(a_all) + len(s_all) - ov_a})
    t = {k: sum(r[k] for r in rows) for k in rows[0] if k not in ("set", "module")}
    t.update(set=label, module="total")
    rows.append(t)
    return rows, t


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--aer", default=AER_GAPS, help="AER gap list (default %(default)s)")
    a = ap.parse_args(argv)

    aer_rows = AN.rd(a.aer)
    n_cone = len(aer_rows)
    n_guarded = sum(1 for r in aer_rows if r["guarded"] == "yes")
    unguarded = {m: set() for m in MODS}
    for r in aer_rows:
        if r["guarded"] != "yes":
            unguarded[r["module"]].add(GA.norm(r["net"]))
    pm = [r for r in AN.rd("results/aqrs/sapc_pairs.csv") if r["in_P_M"] == "1"]
    n_pm = len(pm)
    n_watched = sum(1 for r in pm if r["status"] == "watched")

    blind = GA.blind_pairs()
    gc_s, gc_a = gc_closures()
    sel = selected_spec()
    print("selected spec properties: %d" % len(sel))
    out = []
    for label, allowed in (("sanity: all 33 spec", None), ("153 set: 22 selected spec", sel)):
        rows, t = evaluate(label, allowed, blind, unguarded, gc_s, gc_a)
        out += rows
        aer_set = (n_cone - t["aer_after_all"]) / n_cone
        sapc_set = (n_pm - t["sapc_after_all"]) / n_pm
        print("\n== %s ==" % label)
        print("AER  unwatched: %d -> spec %d -> +gc %d" % (t["aer_before"], t["aer_after_spec"], t["aer_after_all"]))
        print("SAPC unwatched: %d -> spec %d -> +gc %d" % (t["sapc_before"], t["sapc_after_spec"], t["sapc_after_all"]))
        print("unique gaps: %d (overlap %d) -> %d (overlap %d), %.1f%% reduction"
              % (t["unique_before"], t["overlap_before"], t["unique_after"], t["overlap_after"],
                 100 * (1 - t["unique_after"] / float(t["unique_before"]))))
        print("set AER %d/%d = %.3f, set SAPC %d/%d = %.3f, set AQS %.3f (before %.3f)"
              % (n_cone - t["aer_after_all"], n_cone, aer_set, n_pm - t["sapc_after_all"], n_pm, sapc_set,
                 (aer_set + sapc_set) / 2, (n_guarded / n_cone + n_watched / n_pm) / 2))
    with open(AN.rp(*OUT.split("/")), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(out[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(out)
    print("\nwrote %s" % OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
