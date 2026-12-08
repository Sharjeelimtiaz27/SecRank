"""Hit rate of the added properties:  py -3 -m metrics.aqrs_out.hit_rate

Hit rate = share of ADDED properties that detect at least one of the 39 Trojans
(cex on the trojaned module), from the saved per-Trojan results.

  SecRank refinement : 63 kept gap-closing (results/ars/gapclose) + the 22 spec properties
                       selected by the SAPC-out step (results/aqrs_out/selection.csv) = 85
  Exhaustive library : 3,820 SPV information-flow rules (results/ars/infoflow) + 33 kept spec
                       properties (results/ars/spec, spec6) = 3,853
Both are added on top of the same 68 baseline assertions (12/39), so Trojans added per added
property = (TDER - 12) / added.  Writes results/aqrs_out/hit_rate.csv.
"""
import csv
import os
import re

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
rp = lambda *p: os.path.join(REPO, *p)


def rd(rel):
    with open(rp(*rel.split("/")), encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def names(rows, col):
    out = set()
    for r in rows:
        out.update(p.strip() for p in (r.get(col) or "").split(";") if p.strip())
    return out


def main():
    gc_kept = {r["prop"] for r in rd("results/ars/gapclose/gate.csv") if r["kept"] == "1"}
    gc_fire = names(rd("results/ars/gapclose/per_trojan.csv"), "gapclose_props") & gc_kept
    sel = set()
    for r in rd("results/aqrs_out/selection.csv"):
        sel.update(re.findall(r"(spec_\w+)\(", r["selected"]))
    spec_fire = names(rd("results/ars/spec/per_trojan.csv"), "spec_props") | \
        names(rd("results/ars/spec6/per_trojan.csv"), "spec_props")
    spec_kept = {r["prop"] for g in ("spec", "spec6") for r in rd("results/ars/%s/gate.csv" % g)
                 if r["kept"] == "1"}
    n_if = sum(1 for _ in rd("results/ars/infoflow/noflow.csv"))
    if_fire = names(rd("results/ars/infoflow/per_trojan.csv"), "flows")
    tder = {r["category"]: r for r in rd("results/aqrs_out/tder.csv")}["ALL"]
    base = int(tder["baseline"])
    rows = [
        {"set": "SecRank refinement", "added": len(gc_kept) + len(sel),
         "firing": len(gc_fire) + len(sel & spec_fire), "tder": int(tder["plus_selected"])},
        {"set": "Exhaustive library", "added": n_if + len(spec_kept),
         "firing": len(if_fire) + len(spec_kept & spec_fire), "tder": int(tder["full"])},
    ]
    for r in rows:
        r["hit_rate"] = "%.4f" % (r["firing"] / float(r["added"]))
        r["trojans_added"] = r["tder"] - base
        r["trojans_per_added"] = "%.4f" % (r["trojans_added"] / float(r["added"]))
    print("gap-closing %d/%d fire, selected spec %d/%d, info-flow %d/%d, library spec %d/%d"
          % (len(gc_fire), len(gc_kept), len(sel & spec_fire), len(sel), len(if_fire), n_if,
             len(spec_kept & spec_fire), len(spec_kept)))
    cols = ["set", "added", "firing", "hit_rate", "tder", "trojans_added", "trojans_per_added"]
    with open(rp("results", "aqrs_out", "hit_rate.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    for r in rows:
        print("%-20s added %5d  firing %3d  hit %.1f%%  TDER %d/39  +%d Trojans  %.4f per added"
              % (r["set"], r["added"], r["firing"], 100 * float(r["hit_rate"]), r["tder"],
                 r["trojans_added"], float(r["trojans_per_added"])))


if __name__ == "__main__":
    main()
