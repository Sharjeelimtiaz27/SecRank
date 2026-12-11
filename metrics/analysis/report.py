"""Write RESULTS.md: every number of the paper, read from the result files.

    py -3 -m metrics.analysis.report            -> RESULTS.md (repository root)
    py -3 -m metrics.analysis.report --check    exit 1 if RESULTS.md is not up to date

The result files read here are written by the earlier steps of reproduce.py, which parse the
JasperGold reports under results/raw/.  Nothing in RESULTS.md is typed by hand: each section
names the result file(s) it is computed from and the raw reports behind them.
"""
import csv
import json
import os
import re
import sys

from metrics.aqrs_out import hit_rate as HR

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = "RESULTS.md"
N_TROJANS = 39
CATS = ["Availability", "Covert", "DoS", "Integrity", "Leak", "Privilege"]
# Gap report row order and labels of the paper table (logical module -> label)
GAP_ROWS = [("cf", "CF"), ("eti", "ETI"), ("mt", "MT"), ("do", "DO"), ("csr", "CSR"),
            ("ma", "MA"), ("ie", "IE (ibex_id_stage)"), ("ie_ex", "IE (ibex_ex_block)"),
            ("ru", "RU"), ("pmp", "PMP")]


def rows(rel):
    with open(os.path.join(REPO, *rel.split("/")), encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def by_key(table, key):
    return {r[key]: r for r in table}


def pct(a, b, nd=1):
    return "%.*f%%" % (nd, 100.0 * a / b)


def table(head, body):
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in body]
    return out


def ranking():
    with open(os.path.join(REPO, "results", "analysis", "ranking.json"), encoding="utf-8") as fh:
        rk = json.load(fh)
    tb = rk["top_bottom_10"]
    assert tb["top"]["detecting_min"] == tb["top"]["detecting_max"]
    assert tb["bottom"]["detecting_min"] == tb["bottom"]["detecting_max"]
    return {"n": rk["n_assertions"], "detecting": rk["n_detecting"],
            "top10": tb["top"]["detecting_min"], "bottom10": tb["bottom"]["detecting_min"],
            "p_chance": rk["chance_top_10"]["p_random_10_at_least_as_many"],
            "spearman": rk["spearman_aer_sapc"], "definition": rk["definition"]}


def gap_report():
    t = by_key([r for r in rows("results/aqrs_out/gap_closure.csv") if r["set"].startswith("153 set")],
               "module")
    return t


def set_aqs(total):
    nets = rows("results/aqrs/aer_unguarded.csv")
    n, guarded = len(nets), sum(r["guarded"] == "yes" for r in nets)
    pairs = [r for r in rows("results/aqrs/sapc_pairs.csv") if r["in_P_M"] == "1"]
    p, watched = len(pairs), sum(r["status"] == "watched" for r in pairs)
    g0, w0 = guarded / n, watched / p
    g1, w1 = (n - int(total["aer_after_all"])) / n, (p - int(total["sapc_after_all"])) / p
    return {"n_nets": n, "guarded": guarded, "n_pairs": p, "watched": watched,
            "g0": g0, "w0": w0, "g1": g1, "w1": w1, "aqs0": (g0 + w0) / 2, "aqs1": (g1 + w1) / 2}


def refinement():
    gate = rows("results/ars/gapclose/gate.csv")
    outputs = rows("results/aqrs_out/gap_outputs.csv")
    status = [r["status"] for r in outputs]
    sel = rows("results/aqrs_out/selection.csv")
    with_t = [r for r in sel if r["selected"] != "no template"]
    names = set()
    for r in with_t:
        names.update(p.split("(")[0] for p in r["selected"].split(";"))
    return {"written": len(gate), "kept": sum(r["kept"] == "1" for r in gate),
            "outputs": len(outputs), "reachable": len(outputs) - status.count("no_input_path"),
            "unwatched": status.count("unobserved"), "with_template": len(with_t),
            "interface": len(names)}


def hit_rates():
    """(added, firing) per row of the detection table, with the sets of metrics.aqrs_out.hit_rate."""
    base = rows("results/tes/trigger_free/per_assertion.csv")
    gc_kept = {r["prop"] for r in HR.rd("results/ars/gapclose/gate.csv") if r["kept"] == "1"}
    gc_fire = HR.names(HR.rd("results/ars/gapclose/per_trojan.csv"), "gapclose_props") & gc_kept
    sel = set()
    for r in HR.rd("results/aqrs_out/selection.csv"):
        sel.update(re.findall(r"(spec_\w+)\(", r["selected"]))
    spec_fire = HR.names(HR.rd("results/ars/spec/per_trojan.csv"), "spec_props") | \
        HR.names(HR.rd("results/ars/spec6/per_trojan.csv"), "spec_props")
    h = by_key(rows("results/aqrs_out/hit_rate.csv"), "set")
    ours, lib = h["SecRank refinement"], h["Exhaustive library"]
    # the two refinement rows must add up to the combined row of hit_rate.csv
    assert len(gc_kept) + len(sel) == int(ours["added"])
    assert len(gc_fire) + len(sel & spec_fire) == int(ours["firing"])
    return {"baseline": (len(base), sum(int(r["n_detected"]) > 0 for r in base)),
            "gapclose": (len(gc_kept), len(gc_fire)),
            "interface": (len(sel), len(sel & spec_fire)),
            "ours": (int(ours["added"]), int(ours["firing"]), int(ours["tder"]), int(ours["trojans_added"])),
            "library": (int(lib["added"]), int(lib["firing"]), int(lib["tder"]), int(lib["trojans_added"]))}


def running_example():
    aer = [r for r in rows("results/aqrs/aer_unguarded.csv") if r["module"] == "ma" and r["net"] == "data_req_o"]
    pairs = [r for r in rows("results/aqrs/sapc_pairs.csv") if r["module"] == "ma"
             and r["signal"] == "data_req_o" and r["in_P_M"] == "1"]
    tes = [r for r in rows("results/tes/trigger_free/per_trojan.csv")
           if r["trojan"] == "ibex_load_store_unit_trojan_DoS"]
    spec = by_key(rows("results/ars/spec/per_trojan.csv"), "trojan")["ibex_load_store_unit_trojan_DoS"]
    sel = [r for r in rows("results/aqrs_out/selection.csv")
           if r["top"] == "ibex_load_store_unit" and r["output"] == "data_req_o"]
    return {"aer_guarded": aer[0]["guarded"], "pairs": len(pairs),
            "blind": sorted(r["input"] for r in pairs if r["status"] == "blind_spot"),
            "baseline_detected": tes[0]["detected_any"], "spec_hits": spec["spec_props"].split(";"),
            "selected": sel[0]["selected"]}


def render():
    rk, gaps, ref, hr, ex = ranking(), gap_report(), refinement(), hit_rates(), running_example()
    tot = gaps["total"]
    aqs = set_aqs(tot)
    tder = by_key(rows("results/aqrs_out/tder.csv"), "category")
    L = ["# SecRank results",
         "",
         "<!-- GENERATED by metrics/analysis/report.py (last step of reproduce.py); do not edit. -->",
         "",
         "Generated by `python -m metrics.analysis.report` from the result files under `results/`, which",
         "the earlier steps of `reproduce.py` parse from the JasperGold reports under `results/raw/`.",
         "Each section names its result file(s) and the raw reports behind them.",
         "",
         "## Ranking validation (Table II)",
         "",
         "Source: `results/analysis/ranking.json` (metrics.analysis.ranking), from",
         "`results/aqrs/aer_per_assertion.csv` (AER; raw `results/raw/aer_coi/`),",
         "`results/aqrs/sapc_per_assertion.csv` (SAPC; raw `results/raw/aqrs_sapc/`) and",
         "`results/tes/trigger_free/per_assertion.csv` (detection; raw `results/raw/tes/trigger_free/`).",
         "",
         "AQS definition: `%s`." % rk["definition"],
         ""]
    L += table(["Measure", "Value"], [
        ["Baseline security assertions", rk["n"]],
        ["Assertions that detect at least one of the %d Trojans" % N_TROJANS, rk["detecting"]],
        ["Detecting assertions among the 10 highest AQS", "%d of 10" % rk["top10"]],
        ["Detecting assertions among the 10 lowest AQS", "%d of 10" % rk["bottom10"]],
        ["Chance of >= %d detecting in a random 10 (hypergeometric)" % rk["top10"],
         "%.3f (%.4f)" % (rk["p_chance"], rk["p_chance"])],
        ["Spearman rank correlation of AER and SAPC (68 assertions)",
         "%.2f (%.3f)" % (rk["spearman"], rk["spearman"])],
    ])
    L += ["",
          "Ties at the cut of the top 10 and bottom 10 are resolved either way with the same count.",
          "",
          "## Gap report of the 68 baseline assertions (Table III)",
          "",
          "Source: `results/aqrs_out/gap_closure.csv` (metrics.aqrs_out.gap_closure), rows",
          "`153 set: 22 selected spec`, columns `*_before`; from `results/aqrs/aer_unguarded.csv`",
          "(AER gaps; raw `results/raw/aer_coi/<m>/coi__<m>__<net>.txt`) and",
          "`results/aqrs/sapc_pairs.csv` (SAPC gaps; raw `results/raw/aqrs_sapc/<m>/`).",
          "AER gap: a cone net that can change without any assertion failing. SAPC gap: an",
          "input-to-security-signal path that no assertion watches. Overlap: SAPC gaps ending at an",
          "AER-gap signal. Unique: distinct gaps. The paper's IE row is the ibex_id_stage row",
          "(ibex_ex_block has no gap).",
          ""]
    body = []
    for m, label in GAP_ROWS + [("total", "Total")]:
        r = gaps[m]
        body.append([label, r["aer_before"], r["sapc_before"], r["overlap_before"], r["unique_before"]])
    L += table(["Module", "AER gaps", "SAPC gaps", "Overlap", "Unique"], body)
    L += ["",
          "## Refinement",
          "",
          "Sources: `results/ars/gapclose/gate.csv` (step 1, clean-RTL gate; raw",
          "`results/raw/ars_gapclose/gate/`), `results/aqrs_out/gap_outputs.csv` and",
          "`results/aqrs_out/selection.csv` (step 2, second SPV pass over the module outputs; raw",
          "`results/raw/aqrs_out_sapc/<m>/`).",
          ""]
    L += table(["Measure", "Value"], [
        ["Step 1: gap-closing assertions written", ref["written"]],
        ["Step 1: kept (proven and non-vacuous on clean RTL)", ref["kept"]],
        ["Step 2: module outputs", ref["outputs"]],
        ["Step 2: outputs reachable from an input", ref["reachable"]],
        ["Step 2: reachable outputs no assertion watches", ref["unwatched"]],
        ["Step 2: unwatched outputs with a specification template", ref["with_template"]],
        ["Step 2: interface assertions from those templates", ref["interface"]],
        ["Refined set: %d + %d + %d" % (rk["n"], ref["kept"], ref["interface"]),
         rk["n"] + ref["kept"] + ref["interface"]],
    ])
    b, g, i = hr["baseline"], hr["gapclose"], hr["interface"]
    lib = hr["library"]
    L += ["",
          "## Trojan detection (Table IV)",
          "",
          "Sources: `results/aqrs_out/tder.csv` (detected Trojans per type) and",
          "`results/aqrs_out/hit_rate.csv` (metrics.aqrs_out.hit_rate), from the per-Trojan files",
          "`results/tes/trigger_free/per_trojan.csv` (baseline; raw `results/raw/tes/trigger_free/`),",
          "`results/ars/gapclose/per_trojan.csv` (raw `results/raw/ars_gapclose/`),",
          "`results/ars/spec/per_trojan.csv`, `results/ars/spec6/per_trojan.csv` (raw",
          "`results/raw/ars_spec/`, `results/raw/ars_spec6/`) and `results/ars/infoflow/per_trojan.csv`",
          "(raw `results/raw/infoflow/`). All Trojan runs are trigger-free: `stopat trojan_active`.",
          "TDER: share of the %d Trojans detected. Hit rate: share of the assertions of that row that" % N_TROJANS,
          "fire on at least one Trojan. Each refinement row includes the rows above it; the library",
          "row is the baseline plus all library properties instead of the two refinement steps.",
          ""]
    n = {c: int(tder[c]["n"]) for c in CATS}
    body = []
    for label, col, (added, fired) in (("Baseline (%d)" % b[0], "baseline", b),
                                       ("+ Gap-closing (+%d)" % g[0], "baseline_gc", g),
                                       ("+ Interface (+%d)" % i[0], "plus_selected", i),
                                       ("Exhaustive library (%s)" % format(lib[0], ","), "full", lib[:2])):
        det = int(tder["ALL"][col])
        body.append([label, "%d/%d" % (det, N_TROJANS), pct(det, N_TROJANS)]
                    + ["%s/%d" % (tder[c][col], n[c]) for c in CATS]
                    + ["%d/%d" % (fired, added), pct(fired, added)])
    L += table(["Assertion set", "Detected", "TDER"] + CATS + ["Firing", "Hit rate"], body)
    ours = hr["ours"]
    c_ours, c_lib = ours[0] / ours[3], lib[0] / lib[3]
    L += ["",
          "Cost per additional detected Trojan over the baseline (`results/aqrs_out/hit_rate.csv`):",
          ""]
    L += table(["Set", "Added", "Detected", "Additional Trojans", "Added per additional Trojan"], [
        ["SecRank refinement", ours[0], "%d/%d" % (ours[2], N_TROJANS), ours[3], "%.1f (%.2f)" % (c_ours, c_ours)],
        ["Exhaustive library", format(lib[0], ","), "%d/%d" % (lib[2], N_TROJANS), lib[3], "%.0f (%.1f)" % (c_lib, c_lib)],
    ])
    L += ["",
          "The library adds %.0f times more properties per additional Trojan (%.1f) and %.0f times more"
          % (c_lib / c_ours, c_lib / c_ours, lib[0] / ours[0]),
          "properties in total (%s against %d)." % (format(lib[0], ","), ours[0]),
          "",
          "## Gap closure and set AQS after refinement (Results text)",
          "",
          "Sources: `results/aqrs_out/gap_closure.csv` (row `total`, columns `*_before` and",
          "`*_after_all`; raw `results/raw/aqrs_gapclose_aer/`, `results/raw/aqrs_gapclose_sapc/`,",
          "`results/raw/aqrs_refined_aer/`, `results/raw/aqrs_refined_sapc/`),",
          "`results/aqrs/aer_unguarded.csv` (%d cone nets, %d guarded) and `results/aqrs/sapc_pairs.csv`"
          % (aqs["n_nets"], aqs["guarded"]),
          "(%d input-to-security-signal paths, %d watched). Set AQS = mean of the guarded share of"
          % (aqs["n_pairs"], aqs["watched"]),
          "cone nets and the watched share of paths.",
          ""]
    u0, u1 = int(tot["unique_before"]), int(tot["unique_after"])
    L += table(["Measure (clean RTL)", "Baseline (68)", "+ Refinement (68 + %d)" % ours[0]], [
        ["AER gaps", tot["aer_before"], tot["aer_after_all"]],
        ["SAPC gaps", tot["sapc_before"], tot["sapc_after_all"]],
        ["Distinct gaps", u0, "%d (-%.0f%%)" % (u1, 100.0 * (1 - u1 / u0))],
        ["Guarded share of cone nets", "%.2f" % aqs["g0"], "%.2f" % aqs["g1"]],
        ["Watched share of paths", "%.2f" % aqs["w0"], "%.2f" % aqs["w1"]],
        ["Set AQS", "%.2f" % aqs["aqs0"], "%.2f" % aqs["aqs1"]],
    ])
    L += ["",
          "## Running example: `data_req_o` of the LSU (Fig. 4)",
          "",
          "Sources: `results/aqrs/aer_unguarded.csv` (raw",
          "`results/raw/aer_coi/ma/coi__ma__data_req_o.txt`), `results/aqrs/sapc_pairs.csv` (raw",
          "`results/raw/aqrs_sapc/ma/`), `results/aqrs_out/selection.csv`,",
          "`results/tes/trigger_free/per_trojan.csv` (raw",
          "`results/raw/tes/trigger_free/ma/ibex_load_store_unit_trojan_DoS_results.txt`) and",
          "`results/ars/spec/per_trojan.csv` (raw",
          "`results/raw/ars_spec/ibex_load_store_unit/ibex_load_store_unit_trojan_DoS_results.txt`).",
          ""]
    L += table(["Measure", "Value"], [
        ["AER: `data_req_o` guarded by a baseline assertion", "yes" if ex["aer_guarded"] == "yes" else "no (AER gap)"],
        ["SAPC: input paths into `data_req_o`", ex["pairs"]],
        ["SAPC: of these, watched by no assertion (SAPC gaps)", "%d (%s)" % (len(ex["blind"]), ", ".join(ex["blind"]))],
        ["Interface assertions selected for `data_req_o`", ex["selected"]],
        ["LSU DoS Trojan detected by the baseline", "yes" if ex["baseline_detected"] == "1" else "no"],
        ["LSU DoS Trojan detected by", ", ".join("`%s`" % s for s in ex["spec_hits"])],
    ])
    return "\n".join(L) + "\n"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    text = render()
    path = os.path.join(REPO, OUT)
    if "--check" in argv:
        cur = ""
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                cur = fh.read().replace("\r\n", "\n")
        if cur != text:
            print("%s is not up to date; run: python -m metrics.analysis.report" % OUT)
            return 1
        print("%s is up to date" % OUT)
        return 0
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("wrote %s" % OUT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
