"""Generate the SAPC JasperGold scripts and their manifests.

    python3 -m metrics.sapc.gen_sapc smoke        -> jasper/sapc/smoke_sapc.tcl (+ manifests)
    python3 -m metrics.sapc.gen_sapc runs [m ...] -> build/sapc/*.tcl, run lists, manifests

Sessions:
  <m>_base       clean design + fail wires.  SPV Q1(i, s) for every primary input i
                 and every driven security signal s; 'prove -all' re-proves the
                 assertions on clean RTL (precondition of Lemma 1).
  <m>_cut_<k>    design D_s: the k-th security signal s is cut with stopat.
                 'prove -all' gives W_fpv(s, A) for every assertion A (cex = a
                 deviation of s makes A fail); SPV s -> fail_A gives W_spv.

Files:
  build/sapc/<session>.tcl          one JasperGold run per session (split mode)
  build/sapc/<m>_all.tcl            all sessions of module m in one run, each in
                                    'catch' (combined mode; needs several
                                    clear -all cycles per run, checked by the smoke test)
  build/sapc/runs_split.txt         '<stage> <module> <run_name> <tcl>' per line
  build/sapc/runs_combined.txt
  results/raw/aqrs_sapc/<m>/<session>_manifest.json   meaning of every query
JasperGold report files: results/raw/aqrs_sapc/<m>/<session>_results.txt

JasperGold commands beyond the BEC set (check_spv, stopat, the optional init
and time-limit lines) come from jasper/sapc/spv_syntax.json; the smoke test prints their help text.
"""
import json
import sys

from metrics.common import paths, tclgen

from . import model
from .spv_results import query_name

SYNTAX_FILE = "jasper/sapc/spv_syntax.json"
SMOKE_TCL = "jasper/sapc/smoke_sapc.tcl"
CALIB_SV = "jasper/sapc/sapc_calib.sv"
SMOKE_MODULE = "csr"


def load_syntax(path=SYNTAX_FILE):
    syn = json.loads(paths.read_text(path))
    for k in ("create", "prove", "stopat"):
        if k not in syn:
            raise ValueError(f"{path}: missing key '{k}'")
    for ph in ("<SRC>", "<DST>", "<NAME>"):
        if ph not in syn["create"]:
            raise ValueError(f"{path}: 'create' must contain {ph}")
    if "<SIG>" not in syn["stopat"]:
        raise ValueError(f"{path}: 'stopat' must contain <SIG>")
    syn.setdefault("init", [])
    syn.setdefault("time_limit", "")
    return syn


def _tcl_safe_comment(text):
    """Comments inside a braced Tcl body must not contain braces or backslashes."""
    return "# " + text.replace("{", "(").replace("}", ")").replace("\\", "/")


def create_line(syn, src, dst, name):
    return syn["create"].replace("<SRC>", src).replace("<DST>", dst).replace("<NAME>", name)


def stopat_line(syn, sig):
    return syn["stopat"].replace("<SIG>", sig)


def guarded_create(syn, src, dst, name):
    """A failing create (e.g. an unsupported source) loses only this query."""
    return (f"if {{[catch {{{create_line(syn, src, dst, name)}}} sapc_e]}} "
            f"{{ puts \"SAPC CREATE FAILED {name}: $sapc_e\" }}")


def guarded_stopat(syn, sig):
    """A failing stopat aborts the whole session.

    No report is written, so results of the uncut design are never read as
    results of D_s."""
    return (f"if {{[catch {{{stopat_line(syn, sig)}}} sapc_e]}} "
            f"{{ error \"SAPC STOPAT FAILED {sig}: $sapc_e\" }}")


def soft_stopat(syn, sig):
    """Calibration only: a failing stopat on an optional construct is logged, not fatal.

    The required checks in the same section must still run.  A failed cut leaves the
    net driven, so its check reads 'proven' instead of the expected 'cex' and fails,
    and the construct is then not trusted, which is the safe outcome."""
    return (f"if {{[catch {{{stopat_line(syn, sig)}}} sapc_e]}} "
            f"{{ puts \"SAPC STOPAT FAILED (optional) {sig}: $sapc_e\" }}")


def raw_dir(m):
    return f"{model.RAW_DIR}/{m}"


def report_path(m, session):
    return f"{raw_dir(m)}/{session}_results.txt"


def manifest_path(m, session):
    return f"{raw_dir(m)}/{session}_manifest.json"


# Sessions.

def _q(kind, k, src, dst, **meaning):
    d = {"name": query_name(kind, k), "q": kind.upper(), "src": src, "dst": dst}
    d.update(meaning)
    return d


def base_session(mm, limit=None):
    """Session dict for <m>_base.  limit: keep only these (i, s) pairs (smoke test)."""
    qs = []
    pairs = model.q1_pairs(mm)
    if limit is not None:
        pairs = [p for p in pairs if p in limit]
    for k, (i, s) in enumerate(pairs, 1):
        qs.append(_q("q1", k, i, s, i=i, s=s))
    name = f"{mm.module}_base"
    return {"session": name, "module": mm.module, "kind": "base", "cut_signal": "", "cut_kind": "",
            "stopat": [], "queries": qs, "report": report_path(mm.module, name),
            "fpv_assertions": [a.name for a in mm.assertions]}


def cut_session(mm, k, s, assertions=None, session_name=None):
    """Session dict for the design with signal s cut.  assertions: subset (smoke test)."""
    nets = model.cut_nets(mm, s, mm.checker_ports, mm.checker_instance)
    use = [a for a in mm.usable_assertions if assertions is None or a.name in assertions]
    qs = []
    if nets:
        # SPV source is the cut net the fail wires read: the net itself for a
        # driven s, the fail-wire checker's copy for an input s
        src = nets[0] if s.kind == "driven" else nets[-1]
        for j, a in enumerate(use, 1):
            qs.append(_q("q2", j, src, a.fail_wire, s=s.jg, A=a.name))
        # Cut witnesses: with the cut in place no input may reach the cut net.
        # Driven s: every primary input -> s (compute_sapc uses those with Q1 = path).
        # Input s: the design input s -> each checker copy.
        wit = [(i, s.jg) for i in mm.inputs] if s.kind == "driven" else [(s.jg, n) for n in nets]
        for j, (src_w, dst_w) in enumerate(wit, 1):
            qs.append(_q("wit", j, src_w, dst_w, s=s.jg, i=src_w))
    name = session_name or f"{mm.module}_cut_{k:02d}"
    return {"session": name, "module": mm.module, "kind": "cut", "cut_signal": s.jg, "cut_kind": s.kind,
            "stopat": nets, "queries": qs, "report": report_path(mm.module, name),
            "fpv_assertions": [a.name for a in mm.assertions if assertions is None or a.name in assertions],
            "note": "" if nets else "input signal not read by any checker: no cut, W = no_path (Lemma 5)"}


def all_sessions(mm):
    out = [base_session(mm)]
    for k, s in enumerate(model.cut_signals(mm), 1):
        out.append(cut_session(mm, k, s))
    return out


def insert_init(lines, syn):
    """Place the SPV init lines BEFORE the first 'analyze'.

    `help check_spv` (JasperGold 2024.06) is explicit: '-init ... must be issued before
    "analyze" and "elaborate" commands. All other SPV commands must follow this
    command.'  The first smoke run emitted init after 'reset' instead, so every
    check_spv -create died with ERROR (ESPV029) 'You must run "check_spv -init"
    before running this command'.  Keep this ordering guarantee in one place.
    """
    init = list(syn.get("init") or [])
    if not init:
        return lines
    for i, ln in enumerate(lines):
        if ln.strip().startswith("analyze"):
            return lines[:i] + init + [""] + lines[i:]
    for i, ln in enumerate(lines):          # no analyze (shouldn't happen): after clear -all
        if ln.strip().startswith("clear -all"):
            return lines[:i + 1] + init + lines[i + 1:]
    return init + lines


def session_lines(mm, sess, syn, report=None):
    """Tcl lines of one session (without 'exit')."""
    lines = tclgen.preamble(mm.module, append=[mm.fail_file]).rstrip("\n").split("\n")
    lines = insert_init(lines, syn)
    if syn.get("time_limit"):
        lines.append(syn["time_limit"])
    for net in sess["stopat"]:
        lines.append(guarded_stopat(syn, net))
    if sess["queries"]:
        lines.append("")
    for q in sess["queries"]:
        if q["q"] == "Q1":
            what = f"Q1 path {q['i']} -> {q['s']}"
        elif q["q"] == "Q2":
            what = f"W_spv: cut {q['s']}, path {q['src']} -> fail of {q['A']}"
        else:
            what = f"cut witness (expect no path): {q['src']} -> {q['dst']}"
        lines.append(_tcl_safe_comment(what))
        lines.append(guarded_create(syn, q["src"], q["dst"], q["name"]))
    lines.append("")
    lines.append("prove -all")
    if syn["prove"].strip() and syn["prove"].strip() != "prove -all":
        lines.append(syn["prove"])
    lines.append(tclgen.report_results_line(report or sess["report"]))
    return lines


def wrap_catch(label, lines):
    body = "\n".join(("  " + ln) if ln else "" for ln in lines)
    return ("if {[catch {\n" + body + "\n} sapc_err]} {\n"
            f"  puts \"SAPC SECTION {label} FAILED: $sapc_err\"\n"
            "} else {\n"
            f"  puts \"SAPC SECTION {label} DONE\"\n"
            "}\n")


HEADER = ("# GENERATED by metrics/sapc/gen_sapc.py -- do not edit; edit jasper/sapc/spv_syntax.json\n"
          "# and regenerate.  Run from the repo root:\n")


def split_tcl(mm, sess, syn):
    return (HEADER + f"#   bash jasper/run_jg.sh {model.STAGE} {mm.module} {sess['session']} "
            f"{model.BUILD_DIR}/{sess['session']}.tcl\n"
            + wrap_catch(sess["session"], session_lines(mm, sess, syn)) + "exit\n")


def combined_tcl(mm, sessions, syn):
    parts = [HEADER + f"#   bash jasper/run_jg.sh {model.STAGE} {mm.module} {mm.module}_all "
             f"{model.BUILD_DIR}/{mm.module}_all.tcl\n"
             "# Each session is wrapped in 'catch' so that one failing session does not stop the rest.\n"]
    for sess in sessions:
        parts.append(f"\n# ==== session {sess['session']} ({sess['kind']}"
                     + (f", cut {sess['cut_signal']}" if sess["cut_signal"] else "") + ")\n")
        parts.append(wrap_catch(sess["session"], session_lines(mm, sess, syn)))
    parts.append("exit\n")
    return "".join(parts)


def manifest_of(sess, tcl):
    d = dict(sess)
    d["tcl"] = tcl
    d["generated_by"] = "metrics/sapc/gen_sapc.py"
    return d


def write_runs(modules=None, syn=None):
    syn = syn or load_syntax()
    mms = model.build_all(modules)
    split, comb = [], []
    counts = {}
    for m, mm in mms.items():
        sessions = all_sessions(mm)
        for sess in sessions:
            tcl = f"{model.BUILD_DIR}/{sess['session']}.tcl"
            paths.write_text(tcl, split_tcl(mm, sess, syn))
            paths.write_text(manifest_path(m, sess["session"]),
                             json.dumps(manifest_of(sess, tcl), indent=1) + "\n")
            split.append(f"{model.STAGE} {m} {sess['session']} {tcl}")
        ctcl = f"{model.BUILD_DIR}/{m}_all.tcl"
        paths.write_text(ctcl, combined_tcl(mm, sessions, syn))
        comb.append(f"{model.STAGE} {m} {m}_all {ctcl}")
        counts[m] = {"sessions": len(sessions),
                     "q1": len(sessions[0]["queries"]),
                     "q2": sum(len(s["queries"]) for s in sessions[1:]),
                     "fpv_per_cut": len(mm.assertions)}
    paths.write_text(f"{model.BUILD_DIR}/runs_split.txt", "\n".join(split) + "\n")
    paths.write_text(f"{model.BUILD_DIR}/runs_combined.txt", "\n".join(comb) + "\n")
    return counts


# Smoke test.

UNVERIFIED_COMMANDS = ["check_spv", "stopat"]
BEC_COMMANDS = ["analyze", "elaborate", "clock", "reset", "prove", "report"]
OPTIONAL_COMMANDS = ["set_prove_time_limit"]

# calibration queries on jasper/sapc/sapc_calib.sv: (key, src, dst)
CALIB_SPV = [
    ("pos", "a_i", "y_pos_o"),
    ("none", "a_i", "y_none_o"),
    ("mask", "a_i", "y_mask_o"),
    ("seq", "a_i", "y_seq_o"),
    ("cut_a", "a_i", "y_cut_o"),
    ("cut_m", "m", "y_cut_o"),
    ("byp", "a_i", "y_byp_o"),
    ("int_src", "s_q", "y_seq_o"),
    ("bind_pos", "a_i", "u_chk.f"),
    ("bind_neg", "a_i", "u_chk.g"),
    ("self", "a_i", "a_i"),
]
CALIB_STOPAT = ["m", "u_chk.c_i", "y_out_o", "u_sub.p_i", "u_sub.t_o"]
# cuts on ports of an ordinary sub-instance: optional, so a failure is only logged
CALIB_STOPAT_OPTIONAL = ("u_sub.p_i", "u_sub.t_o")
CALIB_FPV = ["cal_fpv_cut", "cal_fpv_keep", "cal_fpv_out", "cal_fpv_port", "cal_fpv_sub_in", "cal_fpv_sub_out"]

# small check on the real csr RTL: Q1 pairs (i, s), and the assertions of the cut sessions
SMOKE_Q1 = [("csr_addr_i", "illegal_csr_insn_o"), ("hart_id_i", "illegal_csr_insn_o"),
            ("csr_op_i", "priv_mode_id_o")]
SMOKE_CUT_DRIVEN = "illegal_csr_insn_o"
SMOKE_CUT_INPUT = "csr_access_i"
SMOKE_ASSERTIONS = ["csr_SEC_1", "csr_SEC_2"]


def smoke_sessions(mm=None):
    """The three csr sessions of the smoke test (deterministic; calib.py reuses them)."""
    mm = mm or model.build_all([SMOKE_MODULE])[SMOKE_MODULE]
    by = {s.jg: s for s in mm.signals}
    b = base_session(mm, limit=set(SMOKE_Q1))
    b["session"] = "smoke_csr_base"
    b["report"] = report_path("smoke", "smoke_csr_base")
    c1 = cut_session(mm, 0, by[SMOKE_CUT_DRIVEN], set(SMOKE_ASSERTIONS), "smoke_csr_cut_driven")
    c1["report"] = report_path("smoke", "smoke_csr_cut_driven")
    c2 = cut_session(mm, 0, by[SMOKE_CUT_INPUT], set(SMOKE_ASSERTIONS), "smoke_csr_cut_input")
    c2["report"] = report_path("smoke", "smoke_csr_cut_input")
    for s in (b, c1, c2):
        s["module"] = "smoke"
        s["logical_module"] = SMOKE_MODULE
    return mm, [b, c1, c2]


def calib_session():
    qs = [{"name": query_name("cal", k), "q": "CAL", "src": src, "dst": dst, "key": key}
          for k, (key, src, dst) in enumerate(CALIB_SPV, 1)]
    return {"session": "smoke_calib", "module": "smoke", "kind": "calib", "cut_signal": "",
            "cut_kind": "", "stopat": list(CALIB_STOPAT), "queries": qs,
            "report": report_path("smoke", "smoke_calib"), "fpv_assertions": list(CALIB_FPV)}


def calib_lines(syn):
    sess = calib_session()
    lines = ["clear -all", f"source {tclgen.PATHS_TCL}", "",
             f"analyze -sv12 {tclgen.fmt_path(CALIB_SV)}", "",
             "elaborate -top sapc_calib", "clock clk_i", "reset -expression {!rst_ni}"]
    lines = insert_init(lines, syn)
    if syn.get("time_limit"):
        lines.append(syn["time_limit"])
    for net in sess["stopat"]:
        lines.append(soft_stopat(syn, net) if net in CALIB_STOPAT_OPTIONAL else guarded_stopat(syn, net))
    lines.append("")
    for q in sess["queries"]:
        lines.append(_tcl_safe_comment(f"calibration '{q['key']}': {q['src']} -> {q['dst']}"))
        lines.append(guarded_create(syn, q["src"], q["dst"], q["name"]))
    lines += ["", "prove -all"]
    if syn["prove"].strip() and syn["prove"].strip() != "prove -all":
        lines.append(syn["prove"])
    lines.append(tclgen.report_results_line(sess["report"]))
    return lines


def smoke_tcl(syn=None):
    syn = syn or load_syntax()
    mm, sessions = smoke_sessions()
    out = [HEADER + f"#   bash jasper/run_jg.sh {model.STAGE} smoke smoke_sapc {SMOKE_TCL}\n"
           "# Then:  python3 -m metrics.sapc.calib\n"
           "#\n"
           "# Section 0 prints what this JasperGold knows about the UNVERIFIED commands.\n"
           "# Section 1 runs SPV/FPV on a calibration design with known answers.\n"
           "# Sections 2-4 run a minimal real SAPC check on csr (base, cut of a driven\n"
           "# signal, cut of an input signal's checker copies).  Sections 2-4 also test\n"
           "# several clear -all cycles in one run (needed for the combined mode).\n",
           "puts \"==== SAPC smoke: Tcl commands matching *spv*: [lsort [info commands *spv*]]\"\n",
           "puts \"==== SAPC smoke: Tcl commands matching *stopat*: [lsort [info commands *stopat*]]\"\n",
           "puts \"==== SAPC smoke: Tcl commands matching *time_limit*: [lsort [info commands *time_limit*]]\"\n",
           # NOTE: `help <cmd>` PRINTS to stdout and returns an empty string, so
           # `puts $msg` prints nothing and the text lands in the log unlabelled.
           # Bracket each call with markers so a reader can find it:
           #   awk '/^HELPSTART check_spv/,/^HELPEND check_spv/' <log>
           # There is no `check_spv -help` switch (ERROR ESW087); only `help check_spv`.
           "foreach c {" + " ".join(UNVERIFIED_COMMANDS + OPTIONAL_COMMANDS + BEC_COMMANDS) + "} {\n"
           "  puts \"HELPSTART $c\"\n"
           "  if {[catch {help $c} msg]} { puts \"help $c failed: $msg\" } elseif {[string length $msg]} { puts $msg }\n"
           "  puts \"HELPEND $c\"\n"
           "}\n",
           "\n# ==== section 1: calibration design jasper/sapc/sapc_calib.sv\n",
           wrap_catch("smoke_calib", calib_lines(syn) + ['puts "AQS_ROOT = $::AQS_ROOT"'])]
    for sess in sessions:
        out.append(f"\n# ==== section: {sess['session']}\n")
        out.append(wrap_catch(sess["session"], session_lines(mm, sess, syn)))
    out.append("exit\n")
    return "".join(out)


def write_smoke(syn=None):
    syn = syn or load_syntax()
    paths.write_text(SMOKE_TCL, smoke_tcl(syn))
    _, sessions = smoke_sessions()
    for sess in [calib_session()] + sessions:
        paths.write_text(manifest_path("smoke", sess["session"]),
                         json.dumps(manifest_of(sess, SMOKE_TCL), indent=1) + "\n")
    return SMOKE_TCL


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] not in ("smoke", "runs"):
        print(__doc__)
        return 2
    if argv[0] == "smoke":
        print("wrote", write_smoke())
        return 0
    mods = argv[1:] or None
    counts = write_runs(mods)
    tot_s = sum(c["sessions"] for c in counts.values())
    for m, c in counts.items():
        print(f"{m:4} sessions={c['sessions']:3} (1 base + {c['sessions'] - 1} cut)  SPV Q1={c['q1']:4} "
              f"SPV W={c['q2']:4}  FPV assertions per cut session={c['fpv_per_cut']}")
    print(f"total sessions {tot_s}; split mode = {tot_s} JasperGold runs, combined mode = "
          f"{len(counts)} runs")
    print(f"wrote {model.BUILD_DIR}/*.tcl, runs_split.txt, runs_combined.txt and "
          f"{model.RAW_DIR}/<m>/*_manifest.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
