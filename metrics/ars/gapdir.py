"""Gap-directed selection: two-part gap report -> deterministic selection -> TDER.

Uses saved results only (no JasperGold).  Stdlib only.

  py -3 -m metrics.ars.gapdir

The gap report of an RTL top has two parts:
  (a) signal gaps: SAPC blind-spot signals (results/aqrs/sapc_pairs.csv, status blind_spot)
      union AER unguarded nets (results/aqrs/aer_coi_unguarded_v2.csv, guarded != yes),
      over the logical modules of that top;
  (b) property-type gaps: the types of none of the top's baseline assertions.
The type of every baseline assertion is fixed in config/property_types.csv, classified from
the assertion text by the first matching rule:
  NONINTERFERENCE  an input never influences an output
  READBACK         a value written to state is later read back unchanged
  DATA             a data/address/result output equals a non-constant function of other values
  INVARIANT        a legality/permission decision, a value fixed to a constant (set or range),
                   or an expression required always true
  PROGRESS         a request/valid/ready/write-enable must be asserted, or a state/value
                   entered or held at a later cycle
  FORM             otherwise: same-cycle consistency among control outputs
A refinement property takes its type from its name prefix (spec_P_ PROGRESS, spec_W_ READBACK,
spec_D_ DATA, spec_A_ INVARIANT; info-flow rules NONINTERFERENCE).  It is selected when its type
is missing at its top and it references (primary) or checks (secondary) a gap signal.

Writes results/ars/gapdir/{assertion_types,module_gaps,selected,per_trojan}.csv
"""
import collections
import csv
import json
import os
import re

from metrics.ars import specprops

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
rp = lambda *p: os.path.join(REPO, *p)
OUT = "results/ars/gapdir"
PROPERTY_TYPES = "config/property_types.csv"

TYPES = ["FORM", "PROGRESS", "DATA", "READBACK", "INVARIANT", "NONINTERFERENCE"]
PREFIX_TYPE = {"P": "PROGRESS", "W": "READBACK", "D": "DATA", "A": "INVARIANT"}
LOGICAL_TOP = {"cf": "ibex_controller", "do": "ibex_controller", "eti": "ibex_controller",
               "mt": "ibex_controller", "csr": "ibex_cs_registers", "ma": "ibex_load_store_unit",
               "ie": "ibex_id_stage", "ie_ex": "ibex_ex_block", "ru": "ibex_wb_stage", "pmp": "ibex_pmp"}
TOPS = ["ibex_controller", "ibex_cs_registers", "ibex_load_store_unit", "ibex_id_stage",
        "ibex_ex_block", "ibex_wb_stage", "ibex_pmp"]
CATS = ["Availability", "Covert", "DoS", "Integrity", "Leak", "Privilege"]
IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
PORT = re.compile(r"\b\w+_(?:i|o|ni)\b")


def csv_rows(path):
    with open(rp(path), encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def write_csv(name, rows, cols):
    os.makedirs(rp(OUT), exist_ok=True)
    with open(rp(OUT, name), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def check(cond, msg):
    if not cond:
        raise SystemExit("HARNESS CHECK FAILED: " + msg)
    print("  check ok: " + msg)


# ---------------------------------------------------------------- (b) type audit
def assertion_types():
    """The fixed type classification of the 68 baseline assertions (config/property_types.csv)."""
    rows = csv_rows(PROPERTY_TYPES)
    cfg = json.load(open(rp("config/modules.json"), encoding="utf-8"))["modules"]
    want = {(m, a) for m, v in cfg.items() for a in v["assertions"]}
    got = {(r["module"], r["assertion"]) for r in rows}
    check(len(rows) == 68 and got == want, "68 classified assertions, names equal config/modules.json")
    check(all(r["type"] in TYPES for r in rows), "every type is one of the six")
    check(all(LOGICAL_TOP[r["module"]] == r["top"] for r in rows), "module -> top mapping consistent")
    return rows


# ---------------------------------------------------------------- (a) signal gaps
def norm(sig):
    return sig.split(".")[-1]


def signal_gaps():
    gaps = collections.defaultdict(set)
    for r in csv_rows("results/aqrs/sapc_pairs.csv"):
        if r["status"] == "blind_spot":
            gaps[LOGICAL_TOP[r["module"]]].add(norm(r["signal"]))
    # AER gaps: the recorded gap list results/aqrs/aer_coi_unguarded_v2.csv, from which the
    # gap-closing targets were drawn (computed before a cone-name correction; the corrected
    # list is results/aqrs/aer_unguarded.csv of metrics.aer.score).
    for r in csv_rows("results/aqrs/aer_coi_unguarded_v2.csv"):
        if r["guarded"] != "yes":
            gaps[LOGICAL_TOP[r["module"]]].add(norm(r["net"]))
    return gaps


# ---------------------------------------------------------------- refinement properties
def strip_past(expr):
    prev = None
    while prev != expr:
        prev, expr = expr, re.sub(r"\$past\([^()]*\)", " ", expr)
    return expr


def split_consequent(body):
    m = re.search(r"\|->|\|=>", body)
    return body[m.end():] if m else body


def checker_props(top):
    """[(name, referenced_ports, checked_ports)] for every assert in the checker of `top`."""
    if top == "ibex_pmp":
        text = specprops.PMP_WRAP
        ports = set(PORT.findall(text.split("%(dut)s")[0]))
        helpers = dict(re.findall(r"wire (\w+) = (.*?);", text, re.S))
        out = []
        for cond, name, expr in re.findall(r"if \((.*?)\) (spec_\w+): assert \((.*?)\);", text):
            full = cond + " " + expr
            out.append((name, full, expr))
    else:
        text = specprops.CHECKERS[top]
        head, body_txt = text.split(");", 1)
        ports = set(PORT.findall(head))
        helpers = dict(re.findall(r"wire (\w+) = (.*?);", body_txt, re.S))
        for name, blk in re.findall(r"logic (\w+);\s*\n(\s*always_ff.*?)\n\s*spec_", body_txt, re.S):
            helpers[name] = blk
        named = {n: b for n, b in re.findall(r"property (\w+)\(.*?\);(.*?)endproperty", body_txt, re.S)}
        out = []
        for name, expr in re.findall(r"(spec_[PWDA]_\w+):\s*assert property\s*\((.*?)\);\s*$", body_txt, re.S | re.M):
            call = re.match(r"\s*(\w+)\(", expr)
            if call and call.group(1) in named:
                expr = named[call.group(1)]
            out.append((name, expr, split_consequent(expr)))
    res = []
    for name, full, cons in out:
        ids, todo, seen = set(), [full], set()
        while todo:                                    # expand checker-local helpers transitively
            t = todo.pop()
            for i in IDENT.findall(t):
                if i in helpers and i not in seen:
                    seen.add(i)
                    todo.append(helpers[i])
                ids.add(i)
        ref = sorted(ids & ports - {"clk_i", "rst_ni"})
        chk = sorted(i for i in set(IDENT.findall(strip_past(cons))) & ports if i.endswith("_o"))
        res.append((name, ref, chk))
    return res


def kept_spec():
    keep = set()
    for r in csv_rows("results/ars/spec/gate.csv"):
        if r["top"] != "ibex_cs_registers" and r["kept"] == "1":
            keep.add((r["top"], r["prop"]))
    for r in csv_rows("results/ars/spec6/gate.csv"):
        if r["top"] == "ibex_cs_registers" and r["kept"] == "1":
            keep.add((r["top"], r["prop"]))
    props = []
    for top in TOPS:
        if top not in specprops.CHECKERS and top != "ibex_pmp":
            continue
        for name, ref, chk in checker_props(top):
            if (top, name) in keep:
                props.append({"family": "spec", "top": top, "prop": name,
                              "type": PREFIX_TYPE[name.split("_")[1]], "ref": ref, "chk": chk})
    check(len(props) == 33 and len(keep) == 33, "33 kept spec properties, all parsed from specprops.py")
    return props


def infoflow_rules():
    rules = [{"family": "infoflow", "top": r["top"], "prop": r["prop"], "type": "NONINTERFERENCE",
              "ref": sorted({r["src"], r["dst"]}), "chk": [r["dst"]], "flow": "%s->%s" % (r["src"], r["dst"])}
             for r in csv_rows("results/ars/infoflow/noflow.csv")]
    check(len(rules) == 3820, "3,820 info-flow rules")
    return rules


# ---------------------------------------------------------------- selection
def select(props, types_present, gaps, key):
    sel = []
    for p in props:
        if p["type"] in types_present[p["top"]]:
            continue
        hit = sorted(set(p[key]) & gaps[p["top"]])
        if hit:
            sel.append(dict(p, gap_signals=hit))
    return sel


# ---------------------------------------------------------------- detection
def detection():
    tes = {r["trojan"]: r for r in csv_rows("results/tes/trigger_free/per_trojan.csv")}
    s6 = {r["trojan"]: r for r in csv_rows("results/ars/spec6/per_trojan.csv")}
    inf = {r["trojan"]: r for r in csv_rows("results/ars/infoflow/per_trojan.csv")}
    check(set(tes) == set(s6) == set(inf) and len(tes) == 39, "39 Trojans in all three per-Trojan files")
    rows = {}
    for t in sorted(tes):
        rows[t] = {"trojan": t, "top": t.split("_trojan_")[0], "category": tes[t]["category"],
                   "base": int(tes[t]["detected_any"]),
                   "spec_hits": set(filter(None, s6[t]["spec_props"].split(";"))),
                   "flow_hits": set(filter(None, inf[t]["flows"].split(";")))}
    check(all(rows[t]["base"] == int(s6[t]["original"]) for t in rows), "baseline equals spec6 `original` column")
    return rows


def detected_by(r, sel):
    spec = {p["prop"] for p in sel if p["family"] == "spec" and p["top"] == r["top"]}
    flow = {p["flow"] for p in sel if p["family"] == "infoflow" and p["top"] == r["top"]}
    return sorted(r["spec_hits"] & spec) + sorted(r["flow_hits"] & flow)


def tder(rows, sel):
    return sum(1 for r in rows.values() if r["base"] or detected_by(r, sel))


def by_cat(rows, sel):
    c = collections.Counter()
    for r in rows.values():
        if r["base"] or detected_by(r, sel):
            c[r["category"]] += 1
    return c


def main():
    print("harness checks")
    types = assertion_types()
    gaps = signal_gaps()
    present = collections.defaultdict(set)
    for r in types:
        present[r["top"]].add(r["type"])
    spec = kept_spec()
    flows = infoflow_rules()
    rows = detection()
    allp = spec + flows
    check(tder(rows, []) == 12, "baseline TDER 12/39")
    check(tder(rows, flows) == 20, "baseline + all info-flow 20/39")
    check(tder(rows, allp) == 36, "baseline + all info-flow + all 33 kept spec 36/39")

    write_csv("assertion_types.csv", types, ["module", "top", "assertion", "type", "rationale"])
    mg = []
    for top in TOPS:
        mods = sorted(m for m, t in LOGICAL_TOP.items() if t == top)
        mg.append({"top": top, "logical_modules": ";".join(mods),
                   "n_assertions": sum(1 for r in types if r["top"] == top),
                   "types_present": ";".join(t for t in TYPES if t in present[top]),
                   "missing_types": ";".join(t for t in TYPES if t not in present[top]),
                   "n_signal_gaps": len(gaps[top]), "signal_gaps": ";".join(sorted(gaps[top]))})
    write_csv("module_gaps.csv", mg, list(mg[0]))

    variants = {"primary": select(allp, present, gaps, "ref"), "secondary": select(allp, present, gaps, "chk")}
    sel_rows = []
    for v, sel in variants.items():
        for p in sel:
            sel_rows.append({"variant": v, "family": p["family"], "top": p["top"], "prop": p["prop"],
                             "flow": p.get("flow", ""), "type": p["type"],
                             "gap_signals": ";".join(p["gap_signals"])})
    write_csv("selected.csv", sel_rows, ["variant", "family", "top", "prop", "flow", "type", "gap_signals"])

    # descriptive sensitivity of the selection to the type of the two id-stage assertions
    sens = {}
    for name, new in (("ie_SEC_1", "INVARIANT"), ("ie_SEC_2", "FORM")):
        pr = collections.defaultdict(set)
        for r in types:
            pr[r["top"]].add(new if r["assertion"] == name else r["type"])
        sens["%s->%s" % (name, new)] = select(allp, pr, gaps, "ref")

    pt = []
    for t, r in rows.items():
        full = detected_by(r, allp)
        pt.append({"trojan": t, "top": r["top"], "category": r["category"], "baseline": r["base"],
                   "full": int(bool(r["base"] or full)),
                   "primary": int(bool(r["base"] or detected_by(r, variants["primary"]))),
                   "secondary": int(bool(r["base"] or detected_by(r, variants["secondary"]))),
                   "full_by": ";".join(full), "primary_by": ";".join(detected_by(r, variants["primary"])),
                   "secondary_by": ";".join(detected_by(r, variants["secondary"]))})
    write_csv("per_trojan.csv", pt, list(pt[0]))

    print("\ntypes present / missing per top")
    for m in mg:
        print("  %-22s present %-38s missing %s" % (m["top"], m["types_present"], m["missing_types"]))
    print("\nselection counts")
    for v, sel in variants.items():
        ns = sum(1 for p in sel if p["family"] == "spec")
        nf = sum(1 for p in sel if p["family"] == "infoflow")
        print("  %-9s spec %2d of 33   info-flow %4d of 3820" % (v, ns, nf))
        for top in TOPS:
            s = [p["prop"] for p in sel if p["family"] == "spec" and p["top"] == top]
            f = sum(1 for p in sel if p["family"] == "infoflow" and p["top"] == top)
            if s or f:
                print("     %-22s spec %s  info-flow %d" % (top, ",".join(s) or "-", f))
    print("\nTDER (/39): baseline %d, full refined set %d, PRIMARY %d, SECONDARY %d" % (
        tder(rows, []), tder(rows, allp), tder(rows, variants["primary"]), tder(rows, variants["secondary"])))
    for k, sel in sens.items():
        print("  sensitivity (descriptive) primary with %s: %d" % (k, tder(rows, sel)))
    print("\ncategory        n  base  full  primary  secondary")
    n = collections.Counter(r["category"] for r in rows.values())
    cb, cf_, cp, cs = by_cat(rows, []), by_cat(rows, allp), by_cat(rows, variants["primary"]), by_cat(rows, variants["secondary"])
    for c in CATS:
        print("  %-12s %2d  %4d  %4d  %7d  %9d" % (c, n[c], cb[c], cf_[c], cp[c], cs[c]))
    print("\nlost vs full refined set (primary)")
    for r in pt:
        if r["full"] and not r["primary"]:
            print("  %-42s full_by=%s" % (r["trojan"], r["full_by"]))
    print("lost vs full refined set (secondary only)")
    for r in pt:
        if r["full"] and r["primary"] and not r["secondary"]:
            print("  %-42s full_by=%s" % (r["trojan"], r["full_by"]))


if __name__ == "__main__":
    main()
