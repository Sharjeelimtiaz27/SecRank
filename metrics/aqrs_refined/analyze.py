"""Readers for the re-runs of the specification (spec_*) properties on clean RTL.

The SAPC sessions are in results/raw/aqrs_refined_sapc/<m>/ and the AER stopat runs (one run per
cone net, with the cone file <m>_cones.txt) in results/raw/aqrs_refined_aer/<m>/; both were
produced by the TCL of metrics.aqrs_refined.gen.  The gap-closure analysis
(metrics.ars.gapclose_targets, metrics.aqrs_out.gap_closure) uses these readers:

  SAPC  a pair (i, s) in P_M is closed by a spec property P iff P is proven in the base session
        (clean RTL) and has a cex in the cut session of s (same rule as W_fpv for the baseline
        assertions).
  AER   a net n is closed by P iff n is in P's cone and P has a cex in the stopat-n run.
"""
import csv
import os
import re

from metrics.common import paths

REPO = paths.REPO_ROOT
RAW_S = os.path.join(REPO, "results", "raw", "aqrs_refined_sapc")
RAW_A = os.path.join(REPO, "results", "raw", "aqrs_refined_aer")
MODS = ["cf", "do", "eti", "mt", "csr", "ma", "ie", "ie_ex", "ru", "pmp"]
# modules with a kept spec property (cf/do/eti/mt have none and were not re-run)
RERUN = ["csr", "ie", "ie_ex", "ma", "ru", "pmp"]
SPEC_ROW = re.compile(r"\.(spec_[A-Za-z0-9_]+)\s+(proven|cex|undetermined|error|unknown|ar_cex)\b")


def rp(*p):
    return os.path.join(REPO, *p)


def rd(p):
    with open(rp(*p.split("/")), encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def spec_status(text):
    """{spec property: status} of one FPV report (ar_cex counts as cex; preconditions skipped)."""
    out = {}
    for ln in (text or "").splitlines():
        if "precondition" in ln:
            continue
        mt = SPEC_ROW.search(ln)
        if mt:
            out[mt.group(1)] = "cex" if mt.group(2) == "ar_cex" else mt.group(2)
    return out


def read(p):
    return open(p, encoding="utf-8", errors="replace").read() if os.path.exists(p) else None
