"""Gap-closing targets.  py -3 -m metrics.ars.gapclose_targets
Writes results/gapclose/targets.csv (module, signal, kind, n_paths), the signals for which the
gap-closing (gc_*) properties were written.
AER: nets with guarded != yes in results/aqrs/aer_coi_unguarded_v2.csv, minus the closed nets of
     results/aqrs_refined/aer_signals_before_after.csv.
SAPC: status == blind_spot pairs in sapc_pairs.csv, minus the pairs closed by the kept
     specification properties (closed_pairs below).

The targets were drawn from the AER gap list aer_coi_unguarded_v2.csv, computed before a
cone-name correction, not from the corrected results/aqrs/aer_unguarded.csv of metrics.aer.score.  The spec AER closure
(results/aqrs_refined/aer_signals_before_after.csv) is not part of this artifact, so
results/gapclose/targets.csv is kept as recorded and main() is not run by reproduce.py.
"""
import collections, csv, os
from metrics.aqrs_refined import analyze as AN
from metrics.sapc import classify as C, compute_sapc as CS, model

rp = AN.rp


def closed_pairs(modules=None, raw_root=None, status=None):
    """{(module, input, signal)} of P_M pairs not watched by the baseline and closed by an added property.

    modules   modules whose SAPC sessions were re-run (default: the spec re-run, AN.RERUN)
    raw_root  directory holding <m>/<session>_results.txt (default: AN.RAW_S)
    status    report text -> {property: status} of the added properties (default: AN.spec_status)
    A pair (i, s) is closed iff some added property proven in the base session has a cex in the
    cut session of s, and no baseline assertion already watched it.
    """
    modules = AN.RERUN if modules is None else modules
    raw_root = AN.RAW_S if raw_root is None else raw_root
    status = AN.spec_status if status is None else status
    cal, equiv = CS.load_calibration(), CS.load_equivalence()
    out = set()
    for m in modules:
        mm = model.build_all([m])[m]
        r = CS.compute_module(mm, cal, equiv or {}, raw_root=raw_root)
        if r["module"]["sapc_status"] != "evaluated":
            continue
        sessions, _ = CS._session_manifests(mm, raw_root)
        cuts = {s["cut_signal"]: s for s in sessions[1:]}
        base = status(CS._report_text(sessions[0], raw_root))
        props = sorted(p for p, st in base.items() if st == "proven")
        sig_info = {}
        for row in r["signal_assertion"]:
            sig_info.setdefault(row["signal"], row)
        base_watch = {(p["input"], p["signal"]) for p in r["pairs"]
                      if p.get("in_P_M") in (1, "1") and p.get("watching")}
        for p in r["pairs"]:
            if p.get("in_P_M") not in (1, "1"):
                continue
            i, s = p["input"], p["signal"]
            sess = cuts.get(s)
            info = sig_info.get(s, {})
            hit = False
            if sess is not None and sess["stopat"]:
                txt = CS._report_text(sess, raw_root)
                if txt is not None:
                    src = info.get("w_source", "") or ""
                    ok = not (info.get("cut_status") in ("failed", "unconfirmed")
                              or src.startswith("input cut") or "sub-instance" in src)
                    if ok:
                        st = status(txt)
                        hit = any(C.fpv_to_answer(st.get(q, "missing")) == C.PATH for q in props)
            if hit and (i, s) not in base_watch:
                out.add((m, i, s.replace("u_dut.", "")))
    return out


def main():
    aer_closed = {(r["module"], n) for r in AN.rd("results/aqrs_refined/aer_signals_before_after.csv")
                  for n in r["closed_nets"].split(";") if n}
    aer = collections.OrderedDict()
    for r in AN.rd("results/aqrs/aer_coi_unguarded_v2.csv"):
        if r["guarded"] != "yes":
            k = (r["module"], r["net"].replace("u_dut.", ""))
            if k not in aer_closed:
                aer[k] = 0
    cl = closed_pairs()
    print("AER remaining %d (closed %d); SAPC pairs closed (recomputed) %d" % (len(aer), len(aer_closed), len(cl)))
    sap = collections.Counter()
    for r in AN.rd("results/aqrs/sapc_pairs.csv"):
        if r["status"] == "blind_spot":
            s = r["signal"].replace("u_dut.", "")
            if (r["module"], r["input"], s) not in cl:
                sap[(r["module"], s)] += 1
    rows = [{"module": m, "signal": s, "kind": "AER", "n_paths": 0} for (m, s) in aer]
    rows += [{"module": m, "signal": s, "kind": "SAPC", "n_paths": n} for (m, s), n in sorted(sap.items())]
    os.makedirs(rp("results", "gapclose"), exist_ok=True)
    with open(rp("results", "gapclose", "targets.csv"), "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["module", "signal", "kind", "n_paths"], lineterminator="\n")
        w.writeheader(); w.writerows(rows)
    tot = sum(sap.values())
    print("SAPC remaining paths %d over %d signals; AER signals %d" % (tot, len(sap), len(aer)))
    top = sap.most_common(10)
    for (m, s), n in top:
        print("  %-5s %-40s %4d%s" % (m, s, n, "  (also AER)" if (m, s) in aer else ""))
    print("top-10 signals cover %d of %d paths (%.0f%%)" % (sum(n for _, n in top), tot, 100.0 * sum(n for _, n in top) / tot))
    bm = collections.Counter()
    for (m, s), n in sap.items():
        bm[m] += n
    print("by module:", dict(bm))


if __name__ == "__main__":
    main()
