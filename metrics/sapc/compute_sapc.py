"""Compute SAPC from the JasperGold reports of the base and cut sessions.

    python3 -m metrics.sapc.compute_sapc [--module m ...] [--skip-calibration]
                                         [--allow-unverified-fail-wires] [--raw-root DIR]

Outputs (results/aqrs/):
  sapc_per_assertion.csv     one row per assertion (68, config/modules.json)
  sapc_per_module.csv        one row per logical module (10)
  sapc_pairs.csv             one row per (input i, security signal s) that was checked
  sapc_pair_assertion.csv    one row per (i, s, A) with (i, s) in P_M (audit trail)
  sapc_signal_assertion.csv  one row per (s, A): W_fpv, W_spv, combined W
  sapc_blind_spots.csv       (i, s) in P_M that no included assertion watches
  sapc_gaps.json             blind spots per module, for the ARS gap report

Definitions (classify.py):
  P_M          = {(i, s): Q1(i, s) = path} U {(s, s): s an input security signal}
  watched(i,s,A) iff (i, s) in P_M and W(s, A) = path
  SAPC_contrib(A)  = |{(i, s) in P_M : watched by A}| / |P_M|
  SAPC_M           = |{(i, s) in P_M : watched by some included A}| / |P_M|
  Point values use definite results only: an undecided W counts as not watched and
  an undecided Q1 pair is outside P_M.
  ..._min / ..._max = exact lower / upper bound over every resolution of the undecided
                     results, undecided Q1 pairs included; see bounds().
  With no included assertion (base report missing, or nothing proven on clean RTL)
  every ratio is empty, pairs get status 'no_assertion_evaluated' and no blind spot
  is reported, because nothing was measured.
"""
import argparse
import csv
import io
import json
import os
import sys

from metrics.common import paths
from metrics.common.jg_results import map_to_inventory, parse_report

from . import classify as C
from . import gen_sapc, model
from .spv_results import MISSING, answers_for, read_manifest

CAL_FILE = f"{model.OUT_DIR}/sapc_calibration.json"


def _write_csv(rel, cols, rows):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, lineterminator="\n", extrasaction="raise")
    w.writeheader()
    for r in rows:
        w.writerow({k: r.get(k, "") for k in cols})
    paths.write_text(rel, buf.getvalue())


def _ratio(n, d):
    return "" if not d else f"{n / d:.4f}"


def bounds(n_watched, n_undecided_w, n_p, q1_could, q1_could_not):
    """(min, max) of a SAPC ratio over every resolution of the undecided results.

    n_watched      pairs in P_M definitely watched
    n_undecided_w  pairs in P_M whose W is undecided (unknown / inconsistent)
    n_p            |P_M| (definite Q1 paths + trivial input pairs)
    q1_could       undecided Q1 pairs that would be watched if their Q1 were a path, for
                   some resolution of W (W != no_path for the assertion / some assertion)
    q1_could_not   undecided Q1 pairs that would not be watched for some resolution of W
                   (W != path for the assertion / no included assertion has W = path)

    max: every undecided W -> watched; every q1_could pair -> path (adds 1 to numerator and
         denominator, which never lowers a ratio <= 1); every other undecided Q1 pair ->
         no path.  min: every undecided W -> not watched; every q1_could_not pair -> path
         and unwatched (adds 1 to the denominator only); the others -> no path.  Both
         resolutions exist, so these are the exact bounds over all resolutions where the
         ratio is defined.  If P_M is empty the extreme resolution would leave the ratio
         undefined, so the bound uses one undecided Q1 pair of the other kind instead.
         Empty string if no resolution gives a defined ratio.
    """
    lo_d = n_p + q1_could_not
    lo = _ratio(n_watched, lo_d) if lo_d else (_ratio(1, 1) if q1_could else "")
    hi_d = n_p + q1_could
    hi = _ratio(n_watched + n_undecided_w + q1_could, hi_d) if hi_d else (_ratio(0, 1) if q1_could_not else "")
    return lo, hi


def subport_gate(s, cal):
    """Reason why W on s cannot be trusted, or ''.

    A driven s with a dotted path and a port scope is a port of an ordinary
    sub-instance (PMP u_dut.<port>).  A stopat on such a port is trusted only if the
    calibration design showed the intended behaviour (calib checks fpv_subport_in and
    fpv_subport_out).  Otherwise a cut that also replaced the parent's variable would
    keep every assertion proven and report a false 'exact' blind spot."""
    if s.kind != "driven" or "." not in s.jg:
        return ""
    if s.scope == "port_input" and not cal.get("subport_input_cut_usable"):
        return "sub-instance input-port cut not calibrated"
    if s.scope == "port_output" and not cal.get("subport_output_cut_usable"):
        return "sub-instance output-port cut not calibrated"
    return ""


def load_equivalence():
    p = paths.rpath(*model.EQUIV_CSV.split("/"))
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as fh:
        return {(r["module"], r["name"]): r["verdict"] for r in csv.DictReader(fh)}


def _session_manifests(mm, raw_root):
    """(sessions, notes): manifests from disk if present, else regenerated."""
    out, notes = [], []
    for sess in gen_sapc.all_sessions(mm):
        rel = gen_sapc.manifest_path(mm.module, sess["session"])
        p = (os.path.join(raw_root, mm.module, os.path.basename(rel)) if raw_root
             else paths.rpath(*rel.split("/")))
        if os.path.exists(p):
            out.append(read_manifest(p))
        else:
            notes.append(f"manifest {rel} missing; regenerated in memory")
            out.append(sess)
    return out, notes


def _report_text(sess, raw_root):
    rep = sess["report"]
    p = (os.path.join(raw_root, sess["module"], os.path.basename(rep)) if raw_root
         else paths.rpath(*rep.split("/")))
    return paths.read_text(p) if os.path.exists(p) else None


def _fpv_statuses(text, mm):
    """{assertion: status} of the original assertions, {assertion: status} of eq_<A>."""
    if text is None:
        return {}, {}
    rows = parse_report(text)
    inv = list(mm.inventory.values())
    matched, _missing, _extra = map_to_inventory(rows, inv, mm.module)
    orig = {a: r.status for a, r in matched.items()}
    eq = {}
    for a in mm.assertions:
        suf = f"u_{mm.module}_fail.eq_{a.name}"
        for r in rows:
            if r.name.endswith("." + suf) or r.name == suf:
                eq[a.name] = r.status
                break
    return orig, eq


def cut_status(s, wit, q1):
    """Whether the stopat really cut s, judged from the witness queries of its session.

    A cut net has no fan-in, so every witness must be 'no_path'.
      failed       some witness found a path (the cut did not take effect)
      confirmed    driven s: every input with Q1(i, s) = path is now blocked;
                   input s: both checker copies are blocked from the design input
      not_needed   driven s with no Q1 path at all (s has no pair in P_M)
      unconfirmed  a needed witness is missing / undetermined / error
    """
    if any(w["answer"] == C.PATH for w in wit):
        return "failed"
    if s.kind == "driven":
        need = [w for w in wit if q1.get((w["i"], s.jg), {}).get("answer") == C.PATH]
        if not need:
            return "not_needed"
    else:
        need = wit
    if need and all(w["answer"] == C.NO_PATH for w in need):
        return "confirmed"
    return "unconfirmed"


def compute_module(mm, cal, equiv, allow_unverified_fw=False, raw_root=None):
    sessions, notes = _session_manifests(mm, raw_root)
    base = sessions[0]
    cuts = {s["cut_signal"]: s for s in sessions[1:]}
    problems = []

    # base session: Q1 answers and the clean-RTL precondition of Lemma 1
    base_ans, pr = answers_for(base, raw_root)
    problems += pr
    q1 = {(q["i"], q["s"]): q for q in base_ans}
    base_text = _report_text(base, raw_root)
    clean, _ = _fpv_statuses(base_text, mm)

    use_spv = bool(cal.get("w_spv_usable"))
    input_cut_ok = bool(cal.get("input_cut_usable"))

    # an assertion is included only if it is proven on clean RTL
    a_rows = {}
    for a in mm.assertions:
        st = clean.get(a.name, MISSING)
        fwv = equiv.get((mm.module, a.name), "missing") if equiv is not None else "missing"
        reason = ""
        if st != "proven":
            reason = f"not proven on clean RTL in the base session (status {st}); Lemma 1 needs it"
        a_rows[a.name] = {"module": mm.module, "assertion": a.name, "clean_status": st,
                          "fail_wire": a.fail_wire, "fail_wire_verdict": fwv,
                          "included": 0 if reason else 1, "exclusion_reason": reason}
    included = [a.name for a in mm.assertions if a_rows[a.name]["included"]]

    # W(s, A) from each cut session
    sig_rows = []
    W = {}
    n_disagree = 0
    n_eq_mismatch = 0
    missing_cut = 0
    cut_counts = {}
    for s in model.cut_signals(mm):
        sess = cuts.get(s.jg)
        txt = _report_text(sess, raw_root) if sess else None
        if sess is None or txt is None:
            missing_cut += 1
        spv_ans, wit = {}, []
        if sess is not None:
            ans, pr = answers_for(sess, raw_root)
            if txt is not None:
                problems += pr
            spv_ans = {q["A"]: q["answer"] for q in ans if q["q"] == "Q2"}
            wit = [q for q in ans if q["q"] == "WIT"]
        fpv, eq = _fpv_statuses(txt, mm)
        static_no = sess is not None and not sess["stopat"]
        cut = "n/a" if static_no else ("missing" if txt is None else cut_status(s, wit, q1))
        cut_counts[cut] = cut_counts.get(cut, 0) + 1
        gate = subport_gate(s, cal)
        for a in mm.assertions:
            if static_no:
                w_fpv, w_spv = "not_run", "not_run"
                w, src = C.NO_PATH, "static (Lemma 5)"
            else:
                w_fpv = C.fpv_to_answer(fpv.get(a.name, MISSING))
                fw_ok = a_rows[a.name]["fail_wire_verdict"] == "equivalent" or allow_unverified_fw
                w_spv = spv_ans.get(a.name, MISSING) if (use_spv and fw_ok and a.fail_wire) else "not_used"
                if s.kind == "input" and not input_cut_ok:
                    w, src = C.UNDET, "input cut not calibrated"
                elif gate:
                    w, src = C.UNDET, gate
                elif cut in ("failed", "unconfirmed"):
                    w, src = (C.ERROR if cut == "failed" else C.UNDET), f"cut {cut}"
                else:
                    w, src = C.combine_w(w_fpv, w_spv)
            if w == C.INCONSISTENT:
                n_disagree += 1
            e = eq.get(a.name, "")
            o = fpv.get(a.name, "")
            eq_mm = int(e in ("proven", "cex") and o in ("proven", "cex") and e != o)
            n_eq_mismatch += eq_mm
            W[(s.jg, a.name)] = w
            sig_rows.append({"module": mm.module, "signal": s.jg, "signal_kind": s.kind,
                             "cut_nets": ";".join(sess["stopat"]) if sess else "", "cut_status": cut,
                             "session": sess["session"] if sess else "", "assertion": a.name,
                             "w_fpv": w_fpv, "w_spv": w_spv, "w": w, "w_source": src,
                             "eq_status": e, "eq_mismatch": eq_mm,
                             "included": a_rows[a.name]["included"]})

    # pairs and P_M
    evaluated = bool(included) and base_text is not None
    pair_rows, pa_rows = [], []
    PM = []
    q1_undecided = []      # (i, s) of driven s whose Q1 answer is undetermined / error / missing
    n_q1 = {"path": 0, "no_path": 0, "other": 0}
    for s in mm.signals:
        if s.kind == "excluded":
            pair_rows.append({"module": mm.module, "input": "", "signal": s.jg, "signal_kind": s.kind,
                              "q1": "", "in_P_M": 0, "status": "excluded", "note": s.reason})
            continue
        cands = [(s.jg, "trivial", "")] if s.kind == "input" else \
            [(i, q1.get((i, s.jg), {}).get("answer", MISSING), q1.get((i, s.jg), {}).get("raw", ""))
             for i in mm.inputs]
        for i, c1, raw in cands:
            if s.kind == "driven":
                n_q1["path" if c1 == C.PATH else "no_path" if c1 == C.NO_PATH else "other"] += 1
            row = {"module": mm.module, "input": i, "signal": s.jg, "signal_kind": s.kind,
                   "q1": c1, "q1_raw": raw}
            if c1 not in (C.PATH, "trivial"):
                row.update(in_P_M=0, status="not_in_P_M" if c1 == C.NO_PATH else "q1_undecided")
                if c1 != C.NO_PATH:
                    q1_undecided.append((i, s.jg))
                pair_rows.append(row)
                continue
            PM.append((i, s.jg))
            classes = {}
            for a in included:
                k = C.classify_pair(c1, W.get((s.jg, a), MISSING))
                classes[a] = k
                pa_rows.append({"module": mm.module, "input": i, "signal": s.jg, "signal_kind": s.kind,
                                "q1": c1, "assertion": a, "w": W.get((s.jg, a), MISSING), "class": k})
            watch = [a for a, k in classes.items() if k in C.REACHED_POINT]
            undec = [a for a, k in classes.items() if k in (C.UNKNOWN, C.INCONSISTENT)]
            if not evaluated:
                status = "no_assertion_evaluated"
            else:
                status = "watched" if watch else ("undecided" if undec else "blind_spot")
            row.update(in_P_M=1, n_watching=len(watch), watching=";".join(watch),
                       n_undecided=len(undec), undecided=";".join(undec), status=status)
            pair_rows.append(row)
            for a in included:
                a_rows[a].setdefault("_pairs", {})[(i, s.jg)] = classes[a]

    # per assertion
    nP = len(PM)
    point_by_pair = {p: [a for a in included if a_rows[a].get("_pairs", {}).get(p) in C.REACHED_POINT]
                     for p in PM}
    for a in mm.assertions:
        r = a_rows[a.name]
        r["n_P_M"] = nP
        if not r["included"]:
            continue
        cl = r.pop("_pairs", {})
        nw = sum(1 for k in cl.values() if k in C.REACHED_POINT)
        nu = sum(1 for k in cl.values() if k == C.UNKNOWN)
        ni = sum(1 for k in cl.values() if k == C.INCONSISTENT)
        uniq = sum(1 for p, ws in point_by_pair.items() if ws == [a.name])
        sigs = sorted({p[1] for p, k in cl.items() if k in C.REACHED_POINT})
        ws = [W.get((s_, a.name), MISSING) for _i, s_ in q1_undecided]
        could = sum(1 for w in ws if w != C.NO_PATH)
        could_not = sum(1 for w in ws if w != C.PATH)
        lo, hi = bounds(nw, nu + ni, nP, could, could_not)
        r.update(n_watched=nw, sapc_contrib=_ratio(nw, nP), n_unknown=nu, n_inconsistent=ni,
                 n_q1_undecided=len(q1_undecided), sapc_contrib_min=lo, sapc_contrib_max=hi,
                 n_unique=uniq, sapc_unique=_ratio(uniq, nP),
                 n_signals_watched=len(sigs), signals_watched=";".join(sigs))
    for r in a_rows.values():
        r.pop("_pairs", None)

    # per module
    watched_pairs = [p for p in PM if point_by_pair[p]]
    blind = [r for r in pair_rows if r.get("status") == "blind_spot"]
    undec = [r for r in pair_rows if r.get("status") == "undecided"]
    sig_in_pm = sorted({p[1] for p in PM})
    sig_watched = sorted({p[1] for p in watched_pairs})
    q1_could = sum(1 for _i, s_ in q1_undecided
                   if any(W.get((s_, a), MISSING) != C.NO_PATH for a in included))
    q1_could_not = sum(1 for _i, s_ in q1_undecided
                       if not any(W.get((s_, a), MISSING) == C.PATH for a in included))
    sapc_min, sapc_max = bounds(len(watched_pairs), len(undec), nP, q1_could, q1_could_not)
    sapc_pt, sig_level = _ratio(len(watched_pairs), nP), _ratio(len(sig_watched), len(sig_in_pm))
    if not evaluated:
        why = ("base report missing" if base_text is None
               else "no assertion proven on clean RTL in the base session")
        notes = [f"SAPC undefined: no assertion evaluated ({why}); no ratio and no blind spot reported"] + notes
        sapc_pt = sapc_min = sapc_max = sig_level = ""
        status_m = "no_assertion_evaluated"
    else:
        status_m = "evaluated"
    mod_row = {
        "module": mm.module, "top": mm.top, "n_inputs": len(mm.inputs),
        "n_security_signals": len(mm.signals), "n_signals_driven": len(mm.driven),
        "n_signals_input": len(mm.input_signals),
        "n_signals_excluded": sum(1 for s in mm.signals if s.kind == "excluded"),
        "n_q1": sum(n_q1.values()), "n_q1_path": n_q1["path"], "n_q1_no_path": n_q1["no_path"],
        "n_q1_undecided": n_q1["other"], "n_P_M": nP,
        "n_assertions": len(mm.assertions), "n_assertions_included": len(included),
        "sapc_status": status_m,
        "n_pairs_watched": len(watched_pairs), "sapc": sapc_pt,
        "n_pairs_undecided": len(undec), "sapc_min": sapc_min, "sapc_max": sapc_max,
        "n_blind_spots": len(blind), "n_signals_in_P_M": len(sig_in_pm),
        "n_signals_watched": len(sig_watched), "sapc_signal_level": sig_level,
        "n_cut_sessions": len(model.cut_signals(mm)), "n_cut_sessions_missing": missing_cut,
        "n_cut_confirmed": cut_counts.get("confirmed", 0), "n_cut_failed": cut_counts.get("failed", 0),
        "n_cut_unconfirmed": cut_counts.get("unconfirmed", 0),
        "n_w_fpv_spv_disagree": n_disagree, "n_eq_mismatch": n_eq_mismatch,
        "w_spv_used": int(use_spv),
        "calibration": cal.get("_label", ""),
        "notes": " | ".join(notes[:3] + problems[:5] + mm.notes),
    }
    gaps = {"status": status_m,
            "blind_spots": [{"input": r["input"], "signal": r["signal"], "signal_kind": r["signal_kind"]}
                            for r in blind],
            "signals_never_watched": ([s for s in sig_in_pm if s not in sig_watched
                                       and not any(r["signal"] == s for r in undec)] if evaluated else []),
            "undecided_pairs": len(undec), "q1_undecided_pairs": len(q1_undecided)}
    if not evaluated:
        gaps["note"] = notes[0]
    return {"assertions": list(a_rows.values()), "module": mod_row, "pairs": pair_rows,
            "pair_assertion": pa_rows, "signal_assertion": sig_rows, "blind": blind, "gaps": gaps,
            "problems": problems}


A_COLS = ["module", "assertion", "included", "exclusion_reason", "clean_status", "fail_wire",
          "fail_wire_verdict", "n_P_M", "n_watched", "sapc_contrib", "n_unknown", "n_inconsistent",
          "n_q1_undecided", "sapc_contrib_min", "sapc_contrib_max", "n_unique", "sapc_unique", "n_signals_watched", "signals_watched"]
M_COLS = ["module", "top", "n_inputs", "n_security_signals", "n_signals_driven", "n_signals_input",
          "n_signals_excluded", "n_q1", "n_q1_path", "n_q1_no_path", "n_q1_undecided", "n_P_M",
          "n_assertions", "n_assertions_included", "sapc_status", "n_pairs_watched", "sapc",
          "n_pairs_undecided", "sapc_min", "sapc_max", "n_blind_spots", "n_signals_in_P_M", "n_signals_watched", "sapc_signal_level",
          "n_cut_sessions", "n_cut_sessions_missing", "n_cut_confirmed", "n_cut_failed", "n_cut_unconfirmed",
          "n_w_fpv_spv_disagree", "n_eq_mismatch",
          "w_spv_used", "calibration", "notes"]
P_COLS = ["module", "input", "signal", "signal_kind", "q1", "q1_raw", "in_P_M", "status", "n_watching",
          "watching", "n_undecided", "undecided", "note"]
PA_COLS = ["module", "input", "signal", "signal_kind", "q1", "assertion", "w", "class"]
SA_COLS = ["module", "signal", "signal_kind", "cut_nets", "cut_status", "session", "assertion", "included",
           "w_fpv",
           "w_spv", "w", "w_source", "eq_status", "eq_mismatch"]
B_COLS = ["module", "input", "signal", "signal_kind"]


def load_calibration(skip=False, path=None):
    p = path or paths.rpath(*CAL_FILE.split("/"))
    if skip:
        cal = json.loads(paths.read_text(p)) if os.path.exists(p) else {}
        cal["_label"] = "SKIPPED (--skip-calibration)"
        cal.setdefault("w_spv_usable", False)
        cal.setdefault("input_cut_usable", False)
        cal.setdefault("subport_input_cut_usable", False)
        cal.setdefault("subport_output_cut_usable", False)
        return cal
    if not os.path.exists(p):
        raise SystemExit(f"{CAL_FILE} not found: run 'python3 -m metrics.sapc.calib' after the smoke test")
    cal = json.loads(paths.read_text(p))
    if not cal.get("passed"):
        raise SystemExit(f"{CAL_FILE}: calibration did not pass; SAPC numbers would not be trustworthy. "
                         "Paste the output of 'python3 -m metrics.sapc.calib'.")
    cal["_label"] = "passed"
    return cal


def run(modules=None, skip_calibration=False, allow_unverified_fw=False, raw_root=None, write=True,
        cal=None):
    cal = cal if cal is not None else load_calibration(skip_calibration)
    equiv = load_equivalence()
    out = {"assertions": [], "modules": [], "pairs": [], "pair_assertion": [], "signal_assertion": [],
           "blind": [], "gaps": {}, "problems": []}
    for m, mm in model.build_all(modules).items():
        r = compute_module(mm, cal, equiv or {}, allow_unverified_fw, raw_root)
        out["assertions"] += r["assertions"]
        out["modules"].append(r["module"])
        out["pairs"] += r["pairs"]
        out["pair_assertion"] += r["pair_assertion"]
        out["signal_assertion"] += r["signal_assertion"]
        out["blind"] += [dict(b) for b in r["blind"]]
        out["gaps"][m] = r["gaps"]
        out["problems"] += r["problems"]
    if equiv is None:
        out["problems"].append(f"{model.EQUIV_CSV} not found: W_spv not used (fail wires unverified)")
    if write:
        d = model.OUT_DIR
        _write_csv(f"{d}/sapc_per_assertion.csv", A_COLS, out["assertions"])
        _write_csv(f"{d}/sapc_per_module.csv", M_COLS, out["modules"])
        _write_csv(f"{d}/sapc_pairs.csv", P_COLS, out["pairs"])
        _write_csv(f"{d}/sapc_pair_assertion.csv", PA_COLS, out["pair_assertion"])
        _write_csv(f"{d}/sapc_signal_assertion.csv", SA_COLS, out["signal_assertion"])
        _write_csv(f"{d}/sapc_blind_spots.csv", B_COLS, out["blind"])
        paths.write_text(f"{d}/sapc_gaps.json", json.dumps(
            {"note": "SAPC blind spots: (input, security signal) pairs with a functional SPV path "
                     "input -> signal that no included assertion watches (W = no_path for all). "
                     "Exact (Lemma 3). A module with status 'no_assertion_evaluated' lists no "
                     "blind spots, because nothing was measured.", "calibration": cal.get("_label", ""), "modules": out["gaps"]},
            indent=1) + "\n")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--module", nargs="*", default=None)
    ap.add_argument("--skip-calibration", action="store_true")
    ap.add_argument("--allow-unverified-fail-wires", action="store_true")
    ap.add_argument("--raw-root", default=None)
    a = ap.parse_args(argv)
    out = run(a.module, a.skip_calibration, a.allow_unverified_fail_wires, a.raw_root)
    for r in out["modules"]:
        print(f"{r['module']:4} P_M={r['n_P_M']:4} watched={r['n_pairs_watched']:4} SAPC={r['sapc'] or '-':6} "
              f"min={r['sapc_min'] or '-':6} max={r['sapc_max'] or '-':6} blind={r['n_blind_spots']:4} included A={r['n_assertions_included']}/"
              f"{r['n_assertions']} missing cut reports={r['n_cut_sessions_missing']} "
              f"FPV/SPV disagree={r['n_w_fpv_spv_disagree']}")
    for p in out["problems"][:20]:
        print("  problem:", p)
    print(f"wrote {model.OUT_DIR}/sapc_*.csv and sapc_gaps.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
