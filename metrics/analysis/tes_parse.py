"""Parse the TES raw reports into the detection matrix and the reporting metrics.

Trojan root (metrics.analysis.trojan_root): --trojan-root DIR | --repaired |
AQS_TROJAN_ROOT; default rtl/ibex/trojaned_security_modules. The paths below are those of the
default root; another root reads results/raw/tes<tag>/ and writes results/tes<tag>/
(tag '_repaired' for rtl/ibex/trojaned_security_modules).

Modes: trigger_free is the main result; plain is parsed and reported beside it. Every
output table has the columns 'mode' and 'trojan_root', summary.json has main_mode /
is_main_result / mode_label, and results/tes/detection_matrix.csv holds the main
(trigger_free) matrix. A Trojan whose file is missing under the root gets status
not_run, with 'file missing' in the note.

Inputs (written by the runs of jasper/tes/run_tes.sh):
  results/raw/tes/<mode>/<m>/<trojan>_results.txt   JasperGold 'report -results'
  results/raw/tes/clean/<m>/clean_results.txt       clean control (fallback: the
                                                    AutoTrans baseline inputs/bec/fpv_baseline;
                                                    ie_ex has none there, so its clean
                                                    control is required)
  results/raw/tes/compile/compile_summary.txt       optional, from compile_check.tcl
  config/trojan_split.json                          frozen refinement / held-out split
  config/tpi_weights.json                           optional {trojan_id: TPI}; not shipped (WTDR not reported)

Per (mode, logical module M, Trojan T, assertion A) the status is the JasperGold status
of A in T's run, as reported: proven | cex | undetermined | error.
Two run-level statuses cover the cases where no property result exists:
  not_run         no report file and no sign that the run was executed or failed
                  (no run log, compile check not failed): the run is still to be done
  not_observable  T is never elaborated under M's bind scope, so no run is needed and
                  detection is 0 by construction. None at present: the 6 ibex_ex_block
                  Trojans run under ie_ex (top ibex_ex_block), so all 39 Trojans are
                  observable and TDER is reported over all 39.
A run without a report is 'error', not not_run, for every assertion of M when:
  * the run log results/raw/tes/<mode>/<M>/<mode>__<M>__<T>.log contains the marker
    'ERROR: TES stopat' (trigger_free: stopat failed, the script exits by design),
  * or the run log has a line starting with ERROR / [ERROR (e.g. analyze/elaborate failed),
  * or the run log exists without such a line (the run was executed but wrote no report),
  * or results/raw/tes/compile/all/compile_check.log says the (M, T) variant failed
    (compile = fail), even when there is no run log.
The note column says which of these applied.
detected = 1 iff status == cex and A is 'proven' in the clean control of M.
Anything else is 0; the reason is in column 'note'.

Outputs per mode in results/tes/<mode>/ (mode = trigger_free (main) | plain):
  detection_matrix.csv  trojan, rtl_module, category, logical_module, assertion,
                        status, detected, then extra columns split, clean_status,
                        precondition, jg_name, bound, note, mode, trojan_root
  per_assertion.csv     module, assertion, n_trojans_run (runs with a report), n_valid
                        (runs whose status is proven/cex/undetermined, i.e. not error),
                        n_detected, n_undetermined, n_error, n_not_run,
                        detection_rate = n_detected / n_valid, detected_trojans
  per_trojan.csv        trojan, rtl_module, category, split, logical_modules, observable,
                        detected_any, n_assertions, n_triggered, aad_pct, any_undetermined,
                        any_error, detecting_assertions
  aad.csv               trojan, logical_module, n_assertions, n_triggered, aad_pct
  summary.json          TDER (all 39 / observable / per split / per category / per
                        RTL module), WTDR status, completeness
The main-mode (trigger_free) matrix is also copied to results/tes/detection_matrix.csv;
its 'mode' column says trigger_free.

Run:  python3 -m metrics.analysis.tes_parse [--mode trigger_free|plain|all] [--allow-incomplete]
                                            [--trojan-root DIR | --repaired]
"""
import csv
import io
import json
import os
import sys

from metrics.common import paths
from metrics.common.assertions import load_all
from metrics.common.jg_results import map_to_inventory, parse_report_file, precondition_status

from . import tes_gen, trojan_root

MATRIX_COLUMNS = ["trojan", "rtl_module", "category", "logical_module", "assertion", "status",
                  "detected", "split", "clean_status", "precondition", "jg_name", "bound", "note",
                  "mode", "trojan_root"]
MAIN_MODE = tes_gen.MAIN_MODE
REPORTED_MODES = tes_gen.REPORTED_MODES
PROPERTY_STATUSES = ("proven", "cex", "undetermined", "error")


def load_split():
    with open(paths.rpath("config", "trojan_split.json"), encoding="utf-8") as fh:
        d = json.load(fh)
    return {t["id"]: t for t in d["trojans"]}


def load_tpi(path="config/tpi_weights.json"):
    p = paths.rpath(*path.split("/"))
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as fh:
        return {k: float(v) for k, v in json.load(fh).items()}


def assertion_statuses(report_file, assertions, module):
    """{assertion: (status, jg_name, bound, precondition, note)} or None if no report."""
    if not os.path.exists(paths.rpath(*report_file.split("/"))):
        return None
    rows = parse_report_file(paths.rpath(*report_file.split("/")))
    matched, missing, extra = map_to_inventory(rows, assertions, module)
    out = {}
    for a in assertions:
        if a.module != module:
            continue
        r = matched.get(a.name)
        if r is None:
            out[a.name] = ("error", "", "", "", "no row for this assertion in the report")
        else:
            pre = ";".join(precondition_status(rows, r))
            out[a.name] = (r.status, r.name, r.bound, pre, "")
    return out


def clean_reference(module, assertions, raw_root=None):
    """Clean statuses of M: the TES clean control if present, else the BEC baseline."""
    raw_root = raw_root or tes_gen.RAW
    ctrl = f"{raw_root}/clean/{module}/clean_results.txt"
    st = assertion_statuses(ctrl, assertions, module)
    if st is not None:
        return {k: v[0] for k, v in st.items()}, ctrl
    bec = f"inputs/bec/fpv_baseline/{module}_fpv_baseline.txt"
    st = assertion_statuses(bec, assertions, module)
    if st is None:
        # ie_ex has no BEC report: without the TES clean control no CEX can count as a
        # detection (ie_SEC_3 must first be proven on clean RTL)
        return {}, (f"no clean reference: neither {ctrl} nor {bec} exists; "
                    f"run the TES clean control of {module} first")
    return {k: v[0] for k, v in st.items()}, bec


def scan_run_log(rel):
    """(exists, kind, first line) of a run log; kind = stopat | error | none."""
    p = paths.rpath(*rel.split("/"))
    if not os.path.exists(p):
        return False, "", ""
    first_err = ""
    for ln in paths.read_text(p).splitlines():
        s = ln.strip()
        if "ERROR: TES stopat" in s:
            return True, "stopat", s[:300]
        if not first_err and (s.startswith("ERROR") or s.startswith("[ERROR")):
            first_err = s[:300]
    return True, ("error" if first_err else "none"), first_err


def missing_report_status(log_rel, compile_state):
    """(status, note) for a run without a report file; rules in the module docstring."""
    exists, kind, line = scan_run_log(log_rel)
    if kind == "stopat":
        return "error", f"stopat failed (no report; run exited before prove): {line}"
    if kind == "error":
        what = "compile failed" if compile_state == "fail" else "run failed"
        return "error", f"{what} (no report; first ERROR line of {log_rel}: {line})"
    if compile_state == "fail":
        return "error", "compile failed (compile_check.log; no report)"
    if exists:
        return "error", f"run executed (log {log_rel} present, no ERROR line) but wrote no report"
    return "not_run", "no report file and no run log: run not executed"


def compile_log_path(raw_root=None, layout=None):
    L = layout or trojan_root.DEFAULT
    return f"{raw_root or L.raw}/compile/all/compile_check{L.tag}.log"


def load_compile_state(raw_root=None, layout=None):
    """{(module, trojan): 'ok'|'fail'} from the compile check (log first, summary fallback)."""
    L = layout or trojan_root.DEFAULT
    raw_root = raw_root or L.raw
    comp = parse_compile_log(compile_log_path(raw_root, L))
    if comp is not None:
        return {k: v["compile"] for k, v in comp.items()}
    return parse_compile_summary(f"{raw_root}/compile/compile_summary.txt") or {}


def build_matrix(mode, runs=None, assertions=None, raw_root=None, report_of=None,
                 compile_state=None, log_of=None, layout=None):
    """Rows of the detection matrix for one mode (trigger_free = main, or plain).

    layout: metrics.analysis.trojan_root.Layout of the Trojan root (default: original root);
    it sets the default plan, raw_root and run-log names. Runs whose Trojan file is missing
    under the root (available = 0) give status not_run for every assertion.

    report_of(mode, module, trojan) -> repo-relative report path (default: tes_gen layout,
    under raw_root). log_of(mode, module, trojan) -> run log written by jasper/run_jg.sh.
    compile_state: {(module, trojan): 'ok'|'fail'}; default: read from raw_root/compile.
    Trojans that are not observable under M (none at present) are included with status
    not_observable, one row per assertion of the module.
    """
    L = layout or trojan_root.DEFAULT
    raw_root = raw_root or L.raw
    runs = runs if runs is not None else tes_gen.build_plan(write_variants=False, layout=L)
    assertions = assertions if assertions is not None else load_all()
    split = load_split()
    report_of = report_of or (lambda md, m, t: f"{raw_root}/{md}/{m}/{t}_results.txt")
    log_of = log_of or (lambda md, m, t: f"{raw_root}/{md}/{m}/{tes_gen.run_name(md, m, t, L)}.log")
    compile_state = load_compile_state(raw_root, L) if compile_state is None else compile_state
    by_mod = {}
    for a in assertions:
        by_mod.setdefault(a.module, []).append(a)
    clean_cache = {}
    rows = []
    for r in runs:
        if r["mode"] not in (mode, "notobs_ctrl"):
            continue
        m, tid = r["module"], r["trojan"]
        if m not in clean_cache:
            clean_cache[m] = clean_reference(m, assertions, raw_root)
        clean, clean_src = clean_cache[m]
        sp = split.get(tid, {}).get("split", "")
        lab = {"mode": mode, "trojan_root": L.root}
        if not r.get("available", 1):
            for a in by_mod[m]:
                rows.append(dict(trojan=tid, rtl_module=r["rtl_module"], category=r["category"],
                                 logical_module=m, assertion=a.name, status="not_run", detected=0,
                                 split=sp, clean_status=clean.get(a.name, ""), precondition="",
                                 jg_name="", bound="", note=r.get("reason") or "Trojan file missing",
                                 **lab))
            continue
        if r["mode"] == "notobs_ctrl":
            for a in by_mod[m]:
                rows.append(dict(trojan=tid, rtl_module=r["rtl_module"], category=r["category"],
                                 logical_module=m, assertion=a.name, status="not_observable",
                                 detected=0, split=sp, clean_status=clean.get(a.name, ""),
                                 precondition="", jg_name="", bound="",
                                 note="not elaborated under the bind scope: " + r["reason"], **lab))
            continue
        st = assertion_statuses(report_of(mode, m, tid), assertions, m)
        miss = None
        if st is None:
            miss = missing_report_status(log_of(mode, m, tid), compile_state.get((m, tid), ""))
        for a in by_mod[m]:
            cs = clean.get(a.name, "")
            if st is None:
                rows.append(dict(trojan=tid, rtl_module=r["rtl_module"], category=r["category"],
                                 logical_module=m, assertion=a.name, status=miss[0], detected=0,
                                 split=sp, clean_status=cs, precondition="", jg_name="", bound="",
                                 note=miss[1], **lab))
                continue
            status, jg, bound, pre, note = st[a.name]
            det = 1 if (status == "cex" and cs == "proven") else 0
            if status == "cex" and cs != "proven":
                note = (note + "; " if note else "") + f"cex not counted: clean status '{cs}' ({clean_src})"
            rows.append(dict(trojan=tid, rtl_module=r["rtl_module"], category=r["category"],
                             logical_module=m, assertion=a.name, status=status, detected=det,
                             split=sp, clean_status=cs, precondition=pre, jg_name=jg, bound=bound,
                             note=note, **lab))
    return rows


def _pct(n, d):
    return round(100.0 * n / d, 4) if d else None


def _labels(rows):
    """(mode, trojan_root) of a set of matrix rows ('' if the rows carry none)."""
    for r in rows:
        return r.get("mode", ""), r.get("trojan_root", "")
    return "", ""


def per_trojan(rows):
    mode, root = _labels(rows)
    out = {}
    for r in rows:
        t = out.setdefault(r["trojan"], {"trojan": r["trojan"], "rtl_module": r["rtl_module"],
                                         "category": r["category"], "split": r["split"],
                                         "logical_modules": set(), "observable": 0,
                                         "n_assertions": 0, "n_triggered": 0,
                                         "any_undetermined": 0, "any_error": 0, "any_not_run": 0,
                                         "detecting": []})
        t["logical_modules"].add(r["logical_module"])
        if r["status"] == "not_observable":
            continue
        t["observable"] = 1
        t["n_assertions"] += 1
        t["n_triggered"] += int(r["detected"])
        if r["detected"]:
            t["detecting"].append(f"{r['logical_module']}.{r['assertion']}")
        t["any_undetermined"] |= int(r["status"] == "undetermined")
        t["any_error"] |= int(r["status"] == "error")
        t["any_not_run"] |= int(r["status"] == "not_run")
    res = []
    for t in sorted(out.values(), key=lambda x: x["trojan"]):
        res.append({"mode": mode, "trojan_root": root,
                    "trojan": t["trojan"], "rtl_module": t["rtl_module"], "category": t["category"],
                    "split": t["split"], "logical_modules": ";".join(sorted(t["logical_modules"])),
                    "observable": t["observable"], "detected_any": int(t["n_triggered"] > 0),
                    "n_assertions": t["n_assertions"], "n_triggered": t["n_triggered"],
                    "aad_pct": _pct(t["n_triggered"], t["n_assertions"]),
                    "any_undetermined": t["any_undetermined"], "any_error": t["any_error"],
                    "any_not_run": t["any_not_run"],
                    "detecting_assertions": ";".join(t["detecting"])})
    return res


def aad_rows(rows):
    """AAD_T per (Trojan, logical module): assertions triggered / assertions in module x 100."""
    mode, root = _labels(rows)
    acc = {}
    for r in rows:
        if r["status"] == "not_observable":
            continue
        k = (r["trojan"], r["logical_module"])
        a = acc.setdefault(k, [0, 0])
        a[0] += 1
        a[1] += int(r["detected"])
    return [{"mode": mode, "trojan_root": root, "trojan": t, "logical_module": m, "n_assertions": n,
             "n_triggered": d, "aad_pct": _pct(d, n)} for (t, m), (n, d) in sorted(acc.items())]


def per_assertion(rows, assertions=None):
    mode, root = _labels(rows)
    acc = {}
    order = []
    for a in (assertions or []):
        acc[(a.module, a.name)] = {"n_trojans_run": 0, "n_valid": 0, "n_detected": 0,
                                   "n_undetermined": 0, "n_error": 0, "n_not_run": 0, "detected": []}
        order.append((a.module, a.name))
    for r in rows:
        k = (r["logical_module"], r["assertion"])
        if k not in acc:
            acc[k] = {"n_trojans_run": 0, "n_valid": 0, "n_detected": 0, "n_undetermined": 0,
                      "n_error": 0, "n_not_run": 0, "detected": []}
            order.append(k)
        if r["status"] == "not_observable":
            continue
        a = acc[k]
        if r["status"] == "not_run":
            a["n_not_run"] += 1
            continue
        a["n_trojans_run"] += 1
        a["n_valid"] += int(r["status"] in ("proven", "cex", "undetermined"))
        a["n_detected"] += int(r["detected"])
        a["n_undetermined"] += int(r["status"] == "undetermined")
        a["n_error"] += int(r["status"] == "error")
        if r["detected"]:
            a["detected"].append(r["trojan"])
    out = []
    for k in order:
        a = acc[k]
        out.append({"mode": mode, "trojan_root": root,
                    "module": k[0], "assertion": k[1], "n_trojans_run": a["n_trojans_run"],
                    "n_valid": a["n_valid"],
                    "n_detected": a["n_detected"], "n_undetermined": a["n_undetermined"],
                    "n_error": a["n_error"], "n_not_run": a["n_not_run"],
                    "detection_rate": round(a["n_detected"] / a["n_valid"], 6) if a["n_valid"] else "",
                    "detected_trojans": ";".join(a["detected"])})
    return out


def tder(trojans, keyfn=None):
    """TDER = detected Trojans / Trojans in the group x 100 (per group if keyfn)."""
    if keyfn is None:
        n = len(trojans)
        d = sum(t["detected_any"] for t in trojans)
        return {"n": n, "detected": d, "tder_pct": _pct(d, n)}
    groups = {}
    for t in trojans:
        groups.setdefault(keyfn(t), []).append(t)
    return {k: tder(v) for k, v in sorted(groups.items())}


def wtdr(trojans, tpi):
    """WTDR = sum(TPI_i * detected_i) / sum(TPI_i) x 100, or a 'not computed' record."""
    if tpi is None:
        return {"computed": False,
                "reason": "TPI weights not available (no config/tpi_weights.json). The Trojan "
                          "summaries in rtl/ibex/generated_trojans give only a severity label "
                          "(Critical/High/Medium), which is not a TPI value. WTDR left uncomputed."}
    missing = [t["trojan"] for t in trojans if t["trojan"] not in tpi]
    if missing:
        return {"computed": False, "reason": "TPI missing for: " + ", ".join(missing)}
    num = sum(tpi[t["trojan"]] * t["detected_any"] for t in trojans)
    den = sum(tpi[t["trojan"]] for t in trojans)
    return {"computed": True, "wtdr_pct": _pct(num, den) if den else None, "sum_tpi": den}


def summarize(mode, rows, tpi=None, layout=None):
    L = layout or trojan_root.DEFAULT
    pt = per_trojan(rows)
    obs = [t for t in pt if t["observable"]]
    statuses = {}
    for r in rows:
        statuses[r["status"]] = statuses.get(r["status"], 0) + 1
    incomplete = statuses.get("not_run", 0) > 0
    return {
        "mode": mode,
        "mode_label": tes_gen.MODE_LABELS.get(mode, mode),
        "main_mode": MAIN_MODE,
        "is_main_result": mode == MAIN_MODE,
        "trojan_root": L.root,
        "trigger_cut": L.trigger_cut if mode == "trigger_free" else "",
        "complete": not incomplete,
        "property_status_counts": statuses,
        "tder_all": tder(pt),
        "tder_observable": tder(obs),
        "tder_by_split": tder(pt, lambda t: t["split"]),
        "tder_by_split_observable": tder(obs, lambda t: t["split"]),
        "tder_by_category": tder(pt, lambda t: t["category"]),
        "tder_by_rtl_module": tder(pt, lambda t: t["rtl_module"]),
        "trojans_with_undetermined_and_no_detection": [t["trojan"] for t in pt
                                                       if t["any_undetermined"] and not t["detected_any"]],
        "trojans_with_error": [t["trojan"] for t in pt if t["any_error"]],
        "trojans_not_run": [t["trojan"] for t in pt if t["any_not_run"]],
        "wtdr": wtdr(pt, tpi),
        "notes": [
            "TDER counts a Trojan as detected if at least one assertion of any logical module "
            "it ran in has status cex while being proven on clean RTL.",
            "undetermined is never counted as detected or as proven.",
            "tder_all uses all Trojans of the plan (39); not_observable Trojans count as undetected. "
            "tder_observable excludes them.",
        ],
    }


def _write_csv(rel, rows, cols):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, lineterminator="\n", extrasaction="ignore")
    w.writeheader()
    w.writerows(rows)
    paths.write_text(rel, buf.getvalue())


def write_mode(mode, rows, assertions, tpi, out_root=None, layout=None):
    L = layout or trojan_root.DEFAULT
    out_root = out_root or L.results
    d = f"{out_root}/{mode}"
    _write_csv(f"{d}/detection_matrix.csv", rows, MATRIX_COLUMNS)
    pa = per_assertion(rows, [a for a in assertions])
    _write_csv(f"{d}/per_assertion.csv", pa, list(pa[0].keys()) if pa else ["module"])
    pt = per_trojan(rows)
    _write_csv(f"{d}/per_trojan.csv", pt, list(pt[0].keys()) if pt else ["trojan"])
    ad = aad_rows(rows)
    _write_csv(f"{d}/aad.csv", ad, ["mode", "trojan_root", "trojan", "logical_module", "n_assertions",
                                     "n_triggered", "aad_pct"])
    summ = summarize(mode, rows, tpi, L)
    paths.write_text(f"{d}/summary.json", json.dumps(summ, indent=1) + "\n")
    if mode == MAIN_MODE:
        # top-level copy of the main (trigger_free) matrix
        _write_csv(f"{out_root}/detection_matrix.csv", rows, MATRIX_COLUMNS)
    return summ


def parse_compile_summary(path=f"{tes_gen.RAW}/compile/compile_summary.txt"):
    p = paths.rpath(*path.split("/"))
    if not os.path.exists(p):
        return None
    out = {}
    for ln in paths.read_text(p).splitlines():
        parts = ln.split()
        if len(parts) == 3:
            out[(parts[0], parts[1])] = "ok" if parts[2] == "0" else "fail"
    return out


def parse_compile_log(path=f"{tes_gen.RAW}/compile/all/compile_check.log"):
    """Per variant: Tcl catch rc and the ERROR lines printed between the BEGIN/END markers.

    Both are recorded because an HDL analyze/elaborate error may either make the JasperGold
    Tcl command fail (rc = 1) or only print an error message.
    """
    p = paths.rpath(*path.split("/"))
    if not os.path.exists(p):
        return None
    out, cur = {}, None
    for ln in paths.read_text(p).splitlines():
        s = ln.strip()
        if s.startswith("TES_COMPILE_BEGIN "):
            parts = s.split()
            cur = (parts[1], parts[2])
            out[cur] = {"module": cur[0], "trojan": cur[1], "rc": "", "n_error_lines": 0, "first_error": ""}
        elif s.startswith("TES_COMPILE_END ") and cur:
            out[cur]["rc"] = s.rsplit("rc=", 1)[-1]
            cur = None
        elif cur and (s.startswith("ERROR") or s.startswith("[ERROR")):
            out[cur]["n_error_lines"] += 1
            if not out[cur]["first_error"]:
                out[cur]["first_error"] = s[:300]
    for v in out.values():
        v["compile"] = "ok" if v["rc"] == "0" and v["n_error_lines"] == 0 else "fail"
    return out


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    mode = argv[argv.index("--mode") + 1] if "--mode" in argv else "all"
    allow = "--allow-incomplete" in argv
    L = trojan_root.layout_from_argv(argv)
    modes = list(REPORTED_MODES) if mode == "all" else [mode]
    runs = tes_gen.build_plan(write_variants=False, layout=L)
    assertions = load_all()
    tpi = load_tpi()
    rc = 0
    comp = parse_compile_log(compile_log_path(None, L))
    if comp is not None:
        rows_c = sorted(comp.values(), key=lambda v: (v["module"], v["trojan"]))
        _write_csv(f"{L.results}/compile_check.csv", rows_c,
                   ["module", "trojan", "compile", "rc", "n_error_lines", "first_error"])
        fails = [v for v in rows_c if v["compile"] == "fail"]
        print(f"compile check: {len(rows_c) - len(fails)} ok, {len(fails)} failed "
              f"-> {L.results}/compile_check.csv")
        for v in fails:
            print(f"  compile FAIL {v['module']} {v['trojan']}: {v['first_error'][:120]}")
    print(f"Trojan root {L.root}; main mode {MAIN_MODE}")
    for md in modes:
        rows = build_matrix(md, runs, assertions, layout=L)
        summ = write_mode(md, rows, assertions, tpi, layout=L)
        print(f"[{md}{' (MAIN)' if md == MAIN_MODE else ''}] statuses {summ['property_status_counts']}; "
              f"TDER all={summ['tder_all']['tder_pct']}% observable={summ['tder_observable']['tder_pct']}%; "
              f"complete={summ['complete']}; WTDR computed={summ['wtdr']['computed']}")
        if not summ["complete"]:
            print(f"  {len(summ['trojans_not_run'])} Trojans have runs without a report")
            if not allow:
                rc = 1
    print(f"wrote {L.results}/<mode>/{{detection_matrix,per_assertion,per_trojan,aad}}.csv and summary.json; "
          f"{L.results}/detection_matrix.csv = {MAIN_MODE}")
    return rc


if __name__ == "__main__":
    sys.exit(main())
