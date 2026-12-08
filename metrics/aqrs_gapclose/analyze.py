"""Readers for the re-runs of the kept gap-closing (gc_*) properties on clean RTL.

The SAPC sessions are in results/raw/aqrs_gapclose_sapc/<m>/ and the AER stopat runs in
results/raw/aqrs_gapclose_aer/<run>/ (one run per cone net, cone file <run>_cones.txt); both were
produced by the TCL of metrics.aqrs_gapclose.gen.  Only the properties with kept == 1 in
results/ars/gapclose/gate.csv count (never the gc_env_* / gc_F_* helpers).  Closure rules, used by
metrics.aqrs_out.gap_closure and metrics.aqrs_out.analyze:

  SAPC  a P_M pair (i, s) not watched by a baseline assertion is closed when some kept gc property
        that is proven on the clean base session has a cex in the cut session of s.
  AER   a net n is closed when some kept gc property has n in its cone and a cex in the stopat-n run.

ibex_ex_block (all six gc properties dropped) and ibex_wb_stage (none written) were not re-run.
"""
import os
import re

from metrics.aqrs_refined import analyze as AN
from metrics.ars import gapclose_targets as GT

rp = AN.rp
RAW_S = rp("results", "raw", "aqrs_gapclose_sapc")
RAW_A = rp("results", "raw", "aqrs_gapclose_aer")
MODS = ["cf", "do", "eti", "mt", "csr", "ma", "ie", "ie_ex", "ru", "pmp"]
SAPC_RERUN = ["cf", "do", "eti", "mt", "csr", "ie", "ma", "pmp"]
AER_RUN_OF = {"cf": "ctrl", "do": "ctrl", "eti": "ctrl", "mt": "ctrl", "csr": "csr", "ie": "ie",
              "ma": "ma", "pmp": "pmp"}
GC_ROW = re.compile(r"\.(gc_(?!env|F_)[A-Za-z0-9_]+)\s+(proven|cex|undetermined|error|unknown|ar_cex)\b")


def norm(n):
    return n.replace("u_dut.", "").replace("{", "").replace("}", "").strip()


def kept_names():
    return {r["prop"] for r in AN.rd("results/ars/gapclose/gate.csv") if r["kept"] == "1"}


def gc_status(text, kept):
    """{kept gc property: status} of one FPV report (ar_cex counts as cex)."""
    out = {}
    for ln in (text or "").splitlines():
        if "precondition" in ln:
            continue
        mt = GC_ROW.search(ln)
        if mt and mt.group(1) in kept:
            out[mt.group(1)] = "cex" if mt.group(2) == "ar_cex" else mt.group(2)
    return out


def blind_pairs():
    """{module: set of (input, signal)} with status blind_spot in results/aqrs/sapc_pairs.csv."""
    out = {m: set() for m in MODS}
    for r in AN.rd("results/aqrs/sapc_pairs.csv"):
        if r["status"] == "blind_spot":
            out[r["module"]].add((r["input"], r["signal"].replace("u_dut.", "")))
    return out


def sapc_closed(raw_ok):
    """{module: P_M pairs closed by the kept gc properties}; raw_ok = {module: reports present}."""
    kept = kept_names()
    cl = GT.closed_pairs(modules=[m for m in SAPC_RERUN if raw_ok[m]], raw_root=RAW_S,
                         status=lambda text: gc_status(text, kept))
    out = {m: set() for m in MODS}
    for (m, i, s) in cl:
        out[m].add((i, s))
    return out


def sapc_raw_ok(m):
    base = os.path.join(RAW_S, m, "%s_base_results.txt" % m)
    return os.path.exists(base)


def aer_guarded(run):
    """({prop: set(guarded internal nets)}, {prop: n internal nets}) of one AER run, or None if not run."""
    kept = kept_names()
    cones = AN.read(os.path.join(RAW_A, run, "%s_cones.txt" % run))
    if cones is None:
        return None
    guarded, ncone = {}, {}
    for ln in cones.splitlines():
        p = ln.split()
        if len(p) >= 4 and p[0] == "CONE":
            ident = p[2].split(".")[-1]
            if ident not in kept:
                continue
            nets = [n for n in p[4:] if not n.endswith("_i")]
            g = set()
            for n in nets:
                f = os.path.join(RAW_A, run, "aer__%s.txt" % re.sub(r"[^A-Za-z0-9_]", "_", n))
                if gc_status(AN.read(f), kept).get(ident) == "cex":
                    g.add(norm(n))
            guarded[ident], ncone[ident] = g, len(nets)
    return guarded, ncone
