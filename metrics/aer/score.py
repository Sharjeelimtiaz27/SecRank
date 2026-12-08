"""AER (Assertion Evasion Resistance) per assertion and the set-level AER gap list.

    py -3 -m metrics.aer.score   -> results/aqrs/aer_per_assertion.csv, results/aqrs/aer_unguarded.csv

Inputs
  config/aer_coi.json                  per module: the nets freed by stopat, one FPV run each
                                       (the union of the assertions' single-cycle cones)
  config/aer_cones_per_assertion.json  per assertion: its own cone, the AER denominator
  results/raw/aer_coi/<m>/coi__<m>__<net>.txt   the FPV report of the run that frees <net>
  results/tes/trigger_free/per_assertion.csv     Trojan detections, copied alongside

Definitions
  A is sensitive to net n   <=> A has a cex in the run that frees n (stopat n).
  AER(A) = |internal cone nets A is sensitive to| / |internal cone nets of A|
  Primary inputs (Ibex `_i` suffix) are excluded from the denominator: a primary input is
  already unconstrained in FPV, so freeing it is a no-op (every assertion stays proven).
  aer_with_inputs reports the same ratio with the inputs kept.
  A net is a set-level gap (aer_unguarded.csv, guarded = none) when no assertion of its
  module is sensitive to it.
"""
import csv
import json
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CFG_COI = "config/aer_coi.json"
CFG_CONES = "config/aer_cones_per_assertion.json"
OUT_PER_ASSERTION = "results/aqrs/aer_per_assertion.csv"
OUT_UNGUARDED = "results/aqrs/aer_unguarded.csv"

# Cone names that the JasperGold cone extractor wrote in a form `stopat` cannot resolve
# (ENL002 "Unable to find signal"); their run exists under the resolvable name given here.
ALIAS = {
    # nets of the ibex_pmp instance inside the PMP wrapper: addressed through u_dut
    ("pmp", "access_fault_check_res"): "u_dut.access_fault_check_res",
    ("pmp", "debug_mode_allowed_access"): "u_dut.debug_mode_allowed_access",
    # ALU output port; in ibex_ex_block the same net is the wire alu_cmp_result
    ("ie_ex", "comparison_result_o"): "alu_cmp_result",
}

# Cone names that are not nets of the design, so they cannot be freed; they are left out of
# both the per-assertion denominator and the set-level gap list.
NOT_NETS = {
    # fields of the input structs csr_pmp_mseccfg_i / csr_pmp_cfg_i
    ("pmp", "mml"), ("pmp", "mmwp"), ("pmp", "mode"),
    # fields of mip, assigned straight from the *_i interrupt inputs
    ("csr", "irq_software"), ("csr", "irq_timer"), ("csr", "irq_external"), ("csr", "irq_fast"),
    # checker-local variables of the ie_ex bind file
    ("ie_ex", "expected_decision"), ("ie_ex", "is_branch_cmp"),
}

# The binds read fields of the output exc_cause_o (exc_cause_o.irq_int, .irq_ext,
# .lower_cause); the cone extractor dropped the prefix.  Each listed field is replaced by
# the one freeable net exc_cause_o, which has its own run in each of these modules.
EXC_CAUSE_FIELDS = {"cf": ("irq_ext", "irq_int"),
                    "eti": ("irq_ext", "irq_int", "lower_cause"),
                    "mt": ("irq_ext", "irq_int")}

PER_ASSERTION_COLUMNS = ["module", "assertion", "coi_nets", "guarded", "aer", "coi_with_inputs",
                         "aer_with_inputs", "unguarded_nets", "tes_detected"]
UNGUARDED_COLUMNS = ["module", "net", "drives", "ran", "guarded_by_count", "guarded",
                     "guarding_assertions"]


def rpath(*p):
    return os.path.join(REPO, *p)


def load(rel):
    with open(rpath(*rel.split("/")), encoding="utf-8") as fh:
        return json.load(fh)


def parse_report(path, names):
    """{assertion name: status} of one FPV report; {} if the report is absent.

    Handles the positional `._assert_N` names of the sequential bind files and the direct
    labels (`.a_pmp_SEC_1`) of the PMP immediate assertions.  `names` = {index: name}.
    Precondition rows are skipped.
    """
    nameset = set(names.values())
    st = {}
    if not os.path.exists(path):
        return st
    for line in open(path, encoding="utf-8", errors="ignore"):
        if "precondition" in line:
            continue
        m = re.search(r"\.([A-Za-z_]\w*)\s+(proven|cex|undetermined|error|unknown)\b", line)
        if not m:
            continue
        ident, status = m.group(1), m.group(2)
        im = re.fullmatch(r"_assert_(\d+)", ident)
        if im and int(im.group(1)) in names:
            st[names[int(im.group(1))]] = status
        elif ident in nameset:
            st[ident] = status
    return st


def assertion_names(m, modules):
    """index (1-based, JasperGold _assert_N) -> assertion name, in bind-file order."""
    return {i + 1: a for i, a in enumerate(modules[m]["assertions"])}


def resolve_prop(prop, names):
    """JasperGold property name -> assertion name, or None
    (e.g. <embedded>::ibex_cs_registers.u_csr_assert._assert_1 -> csr_SEC_1)."""
    ident = prop.split(".")[-1]
    im = re.fullmatch(r"_assert_(\d+)", ident)
    if im:
        return names.get(int(im.group(1)))
    return ident if ident in set(names.values()) else None


def per_assertion_cones(m, modules, cones_cfg):
    """assertion name -> set of nets in its own cone."""
    names = assertion_names(m, modules)
    out = {}
    for prop, sigs in cones_cfg.get(m, {}).items():
        a = resolve_prop(prop, names)
        if a:
            out.setdefault(a, set()).update(sigs)
    return out


def tes_detection():
    """assertion name -> number of Trojans it detects (trigger_free)."""
    f = rpath("results", "tes", "trigger_free", "per_assertion.csv")
    with open(f, encoding="utf-8") as fh:
        return {r["assertion"]: int(r["n_detected"]) for r in csv.DictReader(fh)}


def score():
    """(per-assertion rows, set-level net rows)."""
    modules = load("config/modules.json")["modules"]
    coi_cfg = load(CFG_COI)["modules"]
    cones_cfg = load(CFG_CONES)["modules"]
    tes = tes_detection()
    per, ung = [], []
    for m, cfg in coi_cfg.items():
        nets = dict(cfg["coi"])
        if not nets:
            continue
        names = assertion_names(m, modules)
        cones = per_assertion_cones(m, modules, cones_cfg)
        if m in EXC_CAUSE_FIELDS:
            fields = set(EXC_CAUSE_FIELDS[m])
            for f in EXC_CAUSE_FIELDS[m]:
                nets.pop(f, None)
            nets["exc_cause_o"] = "exc_cause_o"
            for a in cones:
                if cones[a] & fields:
                    cones[a] = (cones[a] - fields) | {"exc_cause_o"}
        sens, ran = {}, {}
        for net in nets:
            src = ALIAS.get((m, net), net)
            st = parse_report(rpath("results", "raw", "aer_coi", m, "coi__%s__%s.txt" % (m, src)), names)
            ran[net], sens[net] = bool(st), st
        for net in nets:
            if net.endswith("_i") or (m, net) in NOT_NETS:
                continue
            cex = sorted(a for a, s in sens[net].items() if s == "cex")
            ung.append({"module": m, "net": net, "drives": nets[net], "ran": int(ran[net]),
                        "guarded_by_count": len(cex), "guarded": "yes" if cex else "none",
                        "guarding_assertions": ";".join(cex)})
        for a in modules[m]["assertions"]:
            cone = cones.get(a, set())
            coi = [n for n in nets if n in cone and ran[n]]
            gd = [n for n in coi if sens[n].get(a) == "cex"]
            icoi = [n for n in coi if not n.endswith("_i")]
            ig = [n for n in icoi if sens[n].get(a) == "cex"]
            per.append({"module": m, "assertion": a, "coi_nets": len(icoi), "guarded": len(ig),
                        "aer": ("%.3f" % (len(ig) / float(len(icoi)))) if icoi else "",
                        "coi_with_inputs": len(coi),
                        "aer_with_inputs": ("%.3f" % (len(gd) / float(len(coi)))) if coi else "",
                        "unguarded_nets": ";".join(n for n in icoi if n not in ig),
                        "tes_detected": tes.get(a, "")})
    return per, ung


def write(rel, rows, cols):
    with open(rpath(*rel.split("/")), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def main():
    per, ung = score()
    write(OUT_PER_ASSERTION, per, PER_ASSERTION_COLUMNS)
    write(OUT_UNGUARDED, ung, UNGUARDED_COLUMNS)
    n = len(ung)
    g = sum(1 for r in ung if r["guarded"] == "yes")
    print("set level: %d cone nets, %d guarded, %d unguarded (all ran: %s)"
          % (n, g, n - g, all(r["ran"] == 1 for r in ung)))
    scored = [r for r in per if r["aer"] != ""]
    print("assertions with an AER value: %d / %d" % (len(scored), len(per)))
    print("wrote %s and %s" % (OUT_PER_ASSERTION, OUT_UNGUARDED))
    return 0


if __name__ == "__main__":
    sys.exit(main())
