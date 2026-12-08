"""Check the SAPC smoke run against known answers; gate compute_sapc.

    python3 -m metrics.sapc.calib            (after: bash jasper/sapc/run_sapc.sh smoke)

Reads results/raw/aqrs_sapc/smoke/*_results.txt and writes
results/aqrs/sapc_calibration.json.  compute_sapc stops unless every check in
REQUIRED passes; --skip-calibration overrides this and the CSVs record it.
"""
import json
import os
import sys

from metrics.common import paths
from metrics.common.jg_results import parse_report

from . import gen_sapc, model
from .spv_results import NO_PATH, PATH, parse_spv_report

EXPECTED_SPV = {
    "pos": PATH, "none": NO_PATH, "mask": NO_PATH, "seq": PATH, "cut_a": NO_PATH,
    "cut_m": PATH, "byp": PATH, "int_src": PATH, "bind_pos": PATH, "bind_neg": NO_PATH,
    "self": None,   # informational only
}
EXPECTED_FPV = {"cal_fpv_cut": "cex", "cal_fpv_keep": "proven", "cal_fpv_out": "cex", "cal_fpv_port": "cex",
                "cal_fpv_sub_in": "cex", "cal_fpv_sub_out": "cex"}

# check id -> (description, spv keys, fpv labels)
CHECKS = [
    ("polarity", "SPV 'cex' means path, 'proven' means no path", ["pos", "none"], []),
    ("functional", "SPV is functional: structural-only path a_i -> y_mask_o is NOT reported", ["mask"], []),
    ("sequential", "SPV finds a path through a flop", ["seq"], []),
    ("stopat_cuts", "a stopat net blocks SPV paths through it", ["cut_a"], []),
    ("stopat_source", "a stopat net can be an SPV source", ["cut_m"], []),
    ("bypass", "a path around a stopat net is still found", ["byp"], []),
    ("internal_source", "an internal flop can be an SPV source", ["int_src"], []),
    ("bind_destination", "a net inside a bound instance (u_chk.f) can be an SPV destination", ["bind_pos", "bind_neg"], []),
    ("fpv_cut", "a proven assertion fails once a net it watches is cut", [], ["cal_fpv_cut"]),
    ("fpv_keep", "an assertion that does not watch the cut net stays proven", [], ["cal_fpv_keep"]),
    ("fpv_out_port", "cutting a top-level output port (stopat y_out_o) reaches the bound checker", [], ["cal_fpv_out"]),
    ("fpv_port", "cutting the checker's copy of an input (stopat u_chk.c_i) works", [], ["cal_fpv_port"]),
    ("fpv_subport_in", "cutting an INPUT port of an ordinary sub-instance (stopat u_sub.p_i) changes what the "
                       "sub-instance sees but not the parent's variable", [], ["cal_fpv_sub_in"]),
    ("fpv_subport_out", "cutting an OUTPUT port of an ordinary sub-instance (stopat u_sub.t_o) reaches the "
                        "parent's net", [], ["cal_fpv_sub_out"]),
]
# 'sequential' is required: otherwise an SPV set-up that follows only combinational
# paths would pass, and every Q1 path through a register in the 8 sequential modules
# would be read as 'no path'.
REQUIRED = ["polarity", "functional", "sequential", "stopat_cuts", "bind_destination", "fpv_cut", "fpv_keep",
            "fpv_out_port"]

OUT = f"{model.OUT_DIR}/sapc_calibration.json"


def _read(rel):
    p = paths.rpath(*rel.split("/"))
    return paths.read_text(p) if os.path.exists(p) else None


def _fpv_status(rows, label):
    for r in rows:
        if r.name == label or r.name.endswith("." + label):
            return r.status
    return "missing"


def evaluate(raw_text=None):
    """Evaluate the calibration and the csr smoke sections.

    raw_text: {session_name: report text} for tests; if None the report files are read."""
    def text_of(sess):
        if raw_text is not None:
            return raw_text.get(sess["session"])
        return _read(sess["report"])

    cal = gen_sapc.calib_session()
    txt = text_of(cal)
    res = {"calibration_report": cal["report"], "report_found": txt is not None, "checks": [],
           "spv": {}, "fpv": {}}
    spv = parse_spv_report(txt) if txt else {}
    rows = parse_report(txt) if txt else []
    for q in cal["queries"]:
        r = spv.get(q["name"])
        res["spv"][q["key"]] = {"name": q["name"], "src": q["src"], "dst": q["dst"],
                                "raw": r["raw"] if r else "missing",
                                "answer": r["answer"] if r else "missing",
                                "expected": EXPECTED_SPV[q["key"]]}
    for lab in EXPECTED_FPV:
        res["fpv"][lab] = {"status": _fpv_status(rows, lab), "expected": EXPECTED_FPV[lab]}
    ok_by = {}
    for cid, desc, keys, labs in CHECKS:
        got = [f"{k}={res['spv'][k]['raw']}" for k in keys] + [f"{l}={res['fpv'][l]['status']}" for l in labs]
        ok = all(res["spv"][k]["answer"] == EXPECTED_SPV[k] for k in keys) and \
            all(res["fpv"][l]["status"] == EXPECTED_FPV[l] for l in labs)
        ok_by[cid] = ok
        res["checks"].append({"id": cid, "description": desc, "passed": ok, "observed": ", ".join(got),
                              "required": cid in REQUIRED})
    res["passed"] = all(ok_by[c] for c in REQUIRED)
    res["w_spv_usable"] = res["passed"] and ok_by["stopat_source"]
    res["input_cut_usable"] = ok_by["fpv_port"]
    # Cuts on ports of an ordinary sub-instance (PMP u_dut.<port>) are trusted only if
    # the calibration shows they behave as intended; compute_sapc.subport_gate uses this.
    res["subport_input_cut_usable"] = ok_by["fpv_subport_in"]
    res["subport_output_cut_usable"] = ok_by["fpv_subport_out"]

    # csr smoke sections (real RTL)
    mm, sessions = gen_sapc.smoke_sessions()
    res["csr_sections"] = []
    found = 0
    for sess in sessions:
        t = text_of(sess)
        d = {"session": sess["session"], "report_found": t is not None}
        if t is not None:
            found += 1
            sp = parse_spv_report(t)
            jr = parse_report(t)
            d["spv"] = {q["name"]: {"src": q["src"], "dst": q["dst"],
                                    "raw": sp[q["name"]]["raw"] if q["name"] in sp else "missing",
                                    "answer": sp[q["name"]]["answer"] if q["name"] in sp else "missing"}
                        for q in sess["queries"]}
            d["fpv"] = {}
            for name in sess["fpv_assertions"]:
                a = mm.inventory[name]
                d["fpv"][name] = _fpv_status(jr, a.jg_suffix)
            if sess["kind"] == "base":
                d["clean_all_proven"] = all(v == "proven" for v in d["fpv"].values())
            else:
                agree = []
                for q in sess["queries"]:
                    if q["q"] != "Q2":
                        continue
                    w_spv = d["spv"][q["name"]]["answer"]
                    st = d["fpv"].get(q["A"], "missing")
                    w_fpv = {"cex": PATH, "proven": NO_PATH}.get(st)
                    if w_fpv and w_spv in (PATH, NO_PATH):
                        agree.append({"A": q["A"], "w_fpv": w_fpv, "w_spv": w_spv, "agree": w_fpv == w_spv})
                d["lemma1_agreement"] = agree
                d["cut_witnesses"] = sorted({d["spv"][q["name"]]["raw"] for q in sess["queries"]
                                             if q["q"] == "WIT"})
        res["csr_sections"].append(d)
    res["multi_session_ok"] = found == len(sessions) and res["report_found"]
    return res


def main(argv=None):
    res = evaluate()
    paths.write_text(OUT, json.dumps(res, indent=1) + "\n")
    if not res["report_found"]:
        print(f"calibration report not found: {res['calibration_report']}")
        print("run first:  bash jasper/sapc/run_sapc.sh smoke")
    for c in res["checks"]:
        flag = "PASS" if c["passed"] else "FAIL"
        req = "required" if c["required"] else "optional"
        print(f"  {flag}  {c['id']:17} ({req}) {c['description']}  [{c['observed']}]")
    print(f"  info  self-path a_i -> a_i: {res['spv']['self']['raw']}")
    for d in res["csr_sections"]:
        if not d["report_found"]:
            print(f"  csr section {d['session']}: report not found")
            continue
        extra = ""
        if "clean_all_proven" in d:
            extra = f"clean assertions all proven: {d['clean_all_proven']}"
        else:
            bad = [x for x in d["lemma1_agreement"] if not x["agree"]]
            extra = f"FPV/SPV agreement {len(d['lemma1_agreement']) - len(bad)}/{len(d['lemma1_agreement'])}"
        print(f"  csr section {d['session']}: SPV {[v['raw'] for v in d['spv'].values()]}  "
              f"FPV {d['fpv']}  {extra}")
    print(f"calibration passed: {res['passed']}  (W_spv usable: {res['w_spv_usable']}, "
          f"input-signal cut usable: {res['input_cut_usable']}, "
          f"sub-instance port cut usable: in={res['subport_input_cut_usable']} "
          f"out={res['subport_output_cut_usable']}, combined mode usable: {res['multi_session_ok']})")
    print("wrote", OUT)
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
