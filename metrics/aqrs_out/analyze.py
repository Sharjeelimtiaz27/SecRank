"""Second SPV pass over the module outputs (SAPC-out) analysis:  py -3 -m metrics.aqrs_out.analyze
Reads results/raw/aqrs_out_sapc/<m>/, writes results/aqrs_out/{gap_outputs.csv, selection.csv, tder.csv} and prints:
  1. per top: output targets, outputs with an input path, watched (baseline / kept gc), unobserved,
     undecided;
  2. selection: textual (consequent) match of the unobserved outputs to spec-library / kept gc
     properties, or "no template";
  3. TDER: baseline, baseline+gc, +selected, full (from saved per-Trojan results), overall and per
     category.
If any module's raw reports are missing the run stops, so nothing is computed on partial data.
"""
import csv
import os
import re
import sys

from metrics.aqrs_gapclose import analyze as GA
from metrics.aqrs_out import targets as T
from metrics.common import paths
from metrics.sapc import compute_sapc as CS
from metrics.sapc import classify as C
from metrics.sapc import model

REPO = paths.REPO_ROOT
rp = lambda *p: os.path.join(REPO, *p)
RAW = rp("results", "raw", T.STAGE)
OUTD = rp("results", "aqrs_out")
CATS = ["Availability", "Covert", "DoS", "Integrity", "Leak", "Privilege"]


def rd(rel):
    with open(rp(*rel.split("/")), encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def wr(name, cols, rows):
    os.makedirs(OUTD, exist_ok=True)
    with open(os.path.join(OUTD, name), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def kept_gc():
    return {r["prop"] for r in rd("results/ars/gapclose/gate.csv") if r["kept"] == "1"}


def module_status(m, cal, equiv, kept):
    """{output port name: counts} for module m under baseline + kept gc, or None if not evaluated."""
    mm = T.add_output_targets(model.build_all([m])[m])
    r = CS.compute_module(mm, cal, equiv or {}, raw_root=RAW)
    if r["module"]["sapc_status"] != "evaluated":
        return None
    sessions, _ = CS._session_manifests(mm, RAW)
    cuts = {s["cut_signal"]: s for s in sessions[1:]}
    base_st = GA.gc_status(CS._report_text(sessions[0], RAW), kept)
    props = sorted(p for p, st in base_st.items() if st == "proven")
    sig_info = {}
    for row in r["signal_assertion"]:
        sig_info.setdefault(row["signal"], row)
    outs = dict((jg, n) for jg, n in T.output_ports(m))
    res = {}
    for p in r["pairs"]:
        s = p["signal"]
        if s not in outs or p.get("in_P_M") not in (1, "1"):
            continue
        d = res.setdefault(outs[s], {"pairs": 0, "base": 0, "gc": 0, "undec": 0, "unobs": 0})
        d["pairs"] += 1
        if p.get("status") == "watched":
            d["base"] += 1
            continue
        sess, info = cuts.get(s), sig_info.get(s, {})
        hit = False
        if sess is not None and sess["stopat"] and props:
            txt = CS._report_text(sess, RAW)
            src = info.get("w_source", "") or ""
            ok = txt is not None and not (info.get("cut_status") in ("failed", "unconfirmed")
                                          or src.startswith("input cut") or "sub-instance" in src)
            if ok:
                st = GA.gc_status(txt, kept)
                hit = any(C.fpv_to_answer(st.get(q, "missing")) == C.PATH for q in props)
        if hit:
            d["gc"] += 1
        elif p.get("status") == "blind_spot":
            d["unobs"] += 1
        else:
            d["undec"] += 1
    return res


# ---- property library: checked signal = output ports in the consequent ----

def strip_comments(t):
    t = re.sub(r"/\*.*?\*/", "", t, flags=re.S)
    return re.sub(r"//[^\n]*", "", t)


def consequent_ports(text, ports):
    """{label: set(output ports in the consequent)} for every `label: assert (property)? (...);`."""
    t = strip_comments(text)
    named = {m.group(1): m.group(3) for m in
             re.finditer(r"\bproperty\s+(\w+)\s*(\(.*?\))?\s*;(.*?)\bendproperty\b", t, flags=re.S)}
    out = {}
    for m in re.finditer(r"\b(\w+)\s*:\s*assert\s*(?:property\s*)?\(([^;]*)\)\s*;", t):
        label, body = m.group(1), m.group(2).strip()
        mm = re.fullmatch(r"(\w+)\s*\(.*\)", body, flags=re.S)
        if mm and mm.group(1) in named:
            body = named[mm.group(1)]
        cons = re.split(r"\|->|\|=>", body)[-1]
        out[label] = {x for x in re.findall(r"[A-Za-z_]\w*", cons) if x in ports}
    return out


def library(top, ports, kept):
    """[(prop, source, checked output ports)] of the spec library and kept gc properties of `top`."""
    if top == "ibex_cs_registers":
        sp = {r["prop"] for r in rd("results/ars/spec6/gate.csv") if r["top"] == top and r["kept"] == "1"}
        files = [("spec6", "assertions/refined/spec6/%s__spec.sv" % top, sp)]
    else:
        sp = {r["prop"] for r in rd("results/ars/spec/gate.csv") if r["top"] == top and r["kept"] == "1"}
        files = [("spec", "assertions/refined/spec/%s__spec.sv" % top, sp)]
    files.append(("gc", "assertions/refined/gapclose/%s__gc.sv" % top, kept))
    out = []
    for src, rel, keep in files:
        if not os.path.exists(rp(*rel.split("/"))):
            continue
        for lab, cp in consequent_ports(paths.read_text(rel), ports).items():
            if lab in keep:
                out.append((lab, src, cp))
    return out


def main():
    cal, equiv, kept = CS.load_calibration(), CS.load_equivalence(), kept_gc()
    per_mod, missing = {}, []
    for m in T.MODS:
        r = module_status(m, cal, equiv, kept)
        if r is None:
            missing.append(m)
        per_mod[m] = r
    if missing:
        print("RAW REPORTS MISSING / NOT EVALUATED for: %s -- stop (nothing computed on partial data)" % missing)
        return 1
    # ---- per top: union over the logical modules sharing the top ----
    tops = {}
    for m in T.MODS:
        tops.setdefault(T.TOP_OF[m], []).append(m)
    rows, unobserved = [], {}
    for top, mods in tops.items():
        for o in [n for _, n in T.output_ports(mods[0])]:
            d = [per_mod[m][o] for m in mods if o in per_mod[m]]
            if not d:
                status, n = "no_input_path", 0
            else:
                n = max(x["pairs"] for x in d)
                if any(x["base"] or x["gc"] for x in d):
                    status = "watched"
                elif any(x["undec"] for x in d):
                    status = "undecided"
                else:
                    status = "unobserved"
            by = "baseline" if any(x["base"] for x in d) else ("gc" if any(x["gc"] for x in d) else "")
            rows.append({"top": top, "modules": "+".join(mods), "output": o, "n_pairs": n,
                         "status": status, "watched_by": by})
            if status == "unobserved":
                unobserved.setdefault(top, []).append(o)
    wr("gap_outputs.csv", ["top", "modules", "output", "n_pairs", "status", "watched_by"], rows)
    print("%-22s %7s %9s %9s %6s %10s %9s" % ("top", "outputs", "w/ path", "watched", "by_gc", "unobserved", "undecided"))
    for top in tops:
        rr = [r for r in rows if r["top"] == top]
        print("%-22s %7d %9d %9d %6d %10d %9d" % (
            top, len(rr), sum(r["status"] != "no_input_path" for r in rr),
            sum(r["status"] == "watched" for r in rr), sum(r["watched_by"] == "gc" for r in rr),
            sum(r["status"] == "unobserved" for r in rr), sum(r["status"] == "undecided" for r in rr)))
    # ---- selection ----
    sel_rows, selected = [], set()
    for top, outs in unobserved.items():
        ports = {n for _, n in T.output_ports(tops[top][0])}
        lib = library(top, ports, kept)
        for o in outs:
            hit = sorted((p, s) for p, s, cp in lib if o in cp)
            npairs = next(r["n_pairs"] for r in rows if r["top"] == top and r["output"] == o)
            sel_rows.append({"top": top, "output": o, "n_pairs": npairs,
                             "selected": ";".join("%s(%s)" % h for h in hit) or "no template"})
            selected |= {p for p, _ in hit}
    wr("selection.csv", ["top", "output", "n_pairs", "selected"], sel_rows)
    print("\nunobserved outputs: %d; with a template: %d; no template: %d; selected properties: %d" % (
        len(sel_rows), sum(r["selected"] != "no template" for r in sel_rows),
        sum(r["selected"] == "no template" for r in sel_rows), len(selected)))
    for r in sel_rows:
        print("  %-22s %-28s pairs=%-3s %s" % (r["top"], r["output"], r["n_pairs"], r["selected"]))
    # ---- TDER ----
    gcrows = {r["trojan"]: r for r in rd("results/ars/gapclose/per_trojan.csv")}
    sp = {r["trojan"]: set(filter(None, r["spec_props"].split(";"))) for r in rd("results/ars/spec6/per_trojan.csv")}
    tab = {c: [0, 0, 0, 0, 0] for c in CATS + ["ALL"]}     # n, baseline, +gc, +selected, full
    fired_new = []
    for t, r in gcrows.items():
        b, g, f = int(r["baseline"]), int(r["gapclose"]), int(r["full"])
        fired = set(filter(None, r["gapclose_props"].split(";"))) | sp.get(t, set())
        s = 1 if (b or g or (selected & fired)) else 0
        if s and not (b or g):
            fired_new.append((t, sorted(selected & fired)))
        for c in (r["category"], "ALL"):
            v = tab[c]
            v[0] += 1
            v[1] += b
            v[2] += 1 if (b or g) else 0
            v[3] += s
            v[4] += f
    wr("tder.csv", ["category", "n", "baseline", "baseline_gc", "plus_selected", "full"],
       [{"category": c, "n": v[0], "baseline": v[1], "baseline_gc": v[2], "plus_selected": v[3], "full": v[4]}
        for c, v in tab.items()])
    print("\nTDER (Trojans detected / n)")
    print("%-13s %3s %9s %12s %10s %6s" % ("category", "n", "baseline", "baseline+gc", "+selected", "full"))
    for c in CATS + ["ALL"]:
        v = tab[c]
        print("%-13s %3d %9d %12d %10d %6d" % (c, v[0], v[1], v[2], v[3], v[4]))
    print("newly detected by selected properties (beyond baseline+gc):", fired_new or "none")
    return 0


if __name__ == "__main__":
    sys.exit(main())
