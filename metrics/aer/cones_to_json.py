"""Turn the cone-extraction CONE lines into config/aer_coi.json (+ the per-assertion
denominator, config/aer_cones_per_assertion.json).

Injection set per assertion = the single-cycle path cone:
    CONE = (backward BFS from what the assertion checks)
           INTERSECT (forward BFS from what it observes, leaf outputs seeded by
                      their drivers), both stopping at registers.
The per-MODULE union is what gets freed: one FPV run per signal already reports
every assertion in the module, so runs = sum of union sizes, not union x 68.

Also writes config/aer_cones_per_assertion.json: the per-assertion cone, which is
the DENOMINATOR when scoring (each assertion is scored only over its own cone,
not over the module union).

Filtering:
  - bit-selects / part-selects ({csr_addr[11:10]}) are dropped and their base
    signal kept instead: stopat on a part-select is unreliable, and freeing the
    whole signal is a superset.
  - clk/rst and bind-instance ports were already removed in the TCL.

USAGE
  py -3 -m metrics.aer.cones_to_json
      reads results/raw/aqrs_aer/cone4/<m>_cones.txt and writes config/aer_coi.json and
      config/aer_cones_per_assertion.json.
"""
import argparse
import json
import os
import re

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
rp = lambda *p: os.path.join(REPO, *p)


def base(sig):
    """{csr_addr[11:10]} -> csr_addr ; leave plain names alone."""
    s = sig.strip("{}")
    s = re.sub(r"\[[^\]]*\]", "", s)
    return s.strip()


def usable(sig):
    if not sig or sig in ("clk_i", "rst_ni", "clk", "rst_n"):
        return False
    # a stopat target must be a plain (possibly hierarchical) identifier
    return re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.$]*", sig) is not None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default="cone4",
                    help="subdirectory of results/raw/aqrs_aer to read (default cone4)")
    a = ap.parse_args()
    src = rp("results/raw/aqrs_aer", a.src)
    if not os.path.isdir(src):
        raise SystemExit("no such cone directory: %s" % src)

    mods = json.load(open(rp("config/modules.json"), encoding="utf-8"))["modules"]

    per_assertion, out_modules, total = {}, {}, 0
    aliasfix = {}
    print("%-7s %6s %6s  %s" % ("module", "union", "runs", "dropped(non-identifier)"))
    for m in mods:
        f = os.path.join(src, "%s_cones.txt" % m)
        if not os.path.exists(f):
            continue
        union, dropped = {}, set()
        per_assertion[m] = {}
        nfix = 0
        for ln in open(f, encoding="utf-8", errors="replace"):
            p = ln.split()
            if not p:
                continue
            if p[0] == "ALIASFIX" and len(p) > 3:
                nfix += int(p[3])
                continue
            if p[0] != "CONE":
                continue
            prop, sigs = p[2], p[4:]
            keep = []
            for s in sigs:
                b = base(s)
                if usable(b):
                    keep.append(b)
                    union[b] = b
                else:
                    dropped.add(s)
            per_assertion[m][prop] = sorted(set(keep))
        if not union:
            continue
        aliasfix[m] = nfix
        out_modules[m] = {
            "top": mods[m]["top"],
            "clock": mods[m].get("clock"),
            "reset": mods[m].get("reset"),
            "coi": dict(sorted(union.items())),
        }
        total += len(union)
        print("%-7s %6d %6d  %s" % (m, len(union), len(union), len(dropped)))

    print("TOTAL RUNS: %d   est. %.1f h at 42 s/run" % (total, total * 42 / 3600.0))
    if any(aliasfix.values()):
        print("alias substitutions applied per module: %s"
              % ", ".join("%s=%d" % kv for kv in sorted(aliasfix.items()) if kv[1]))

    doc = {
        "note": ("GENERATED from results/raw/aqrs_aer/%s by metrics/aer/cones_to_json.py. "
                 "Injection set = the single-cycle path cone per assertion: backward BFS from "
                 "what the assertion checks INTERSECT forward BFS from what it observes, both "
                 "stopping at registers (registers are kept as injection points but not expanded "
                 "through; get_flop_info decides what a register is, so no naming "
                 "convention is assumed). The per-module union is freed one signal per FPV run; "
                 "each assertion is SCORED only over its own cone." % a.src),
        "source": "results/raw/aqrs_aer/%s/*_cones.txt" % a.src,
        "modules": out_modules,
    }
    f_coi = rp("config", "aer_coi.json")
    f_pa = rp("config", "aer_cones_per_assertion.json")
    for path, payload in ((f_coi, doc),
                          (f_pa, {"note": "per-assertion AER denominator; see aer_coi.json",
                                  "modules": per_assertion})):
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, indent=2)
            fh.write("\n")
    print("wrote %s and %s" % (os.path.relpath(f_coi, REPO), os.path.relpath(f_pa, REPO)))


if __name__ == "__main__":
    main()
