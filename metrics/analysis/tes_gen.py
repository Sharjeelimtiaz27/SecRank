"""Generate every JasperGold script of the Trojan Evaluation Stage (TES).

Trojan root (metrics.analysis.trojan_root):
  --trojan-root DIR | --repaired | AQS_TROJAN_ROOT    default rtl/ibex/trojaned_security_modules
Each root has its own output tree (jasper/tes/generated<tag>/, build/tes_variants<tag>/,
results/raw/tes<tag>/, jasper/tes/run_tes<tag>.sh; tag '' for the default root,
'_repaired' for rtl/ibex/trojaned_security_modules). A Trojan whose file is missing
under the root is listed in plan.csv with available = 0 and gets no script.

For each logical module M (config/modules.json) and each Trojan file T of M:
  1. take M's analyze order and replace rtl/ibex/original/<R>.sv by T;
  2. every Trojan renames its module, so metrics.common.tclgen.trojan_variant /
     write_trojan_variant_files make the Trojan module the top (for PMP, a copy of
     the wrapper instantiates it) and retarget one line of a copy of the bind file
     (written to build/tes_variants<tag>/, git-ignored). The assertions are unchanged;
  3. elaborate, BEC clock/reset lines, prove -all, report -results.

Run modes, one Tcl per run. trigger_free is the main TES result; plain is generated
and reported beside it, and every table names its mode.
  clean         M on clean RTL through the same flow. Control: every assertion must
                be proven here, and a CEX on a Trojan counts as a detection only if
                the same assertion is proven here.
  trigger_free  main mode; the trigger condition is abstracted with 'stopat'.
                Cut 'trojan_active' (default for every root except the original;
                the repair contract requires this signal): the activation signal is
                free, so the payload can act in any cycle.
                Cut 'counters' (default for the original root, whose files have no
                single activation signal): trojan_counter / trojan_counter1/2 are
                free, so the trigger can fire after a few cycles instead of after
                5,482 to 24,790 counting events. Override with --trigger-cut.
  plain         the Trojan as written, with its real trigger.
  notobs_ctrl   optional control for a Trojan whose RTL file is analyzed for M but
                never elaborated under M's top (expected result = clean). Empty in
                the current configuration, since the ibex_ex_block Trojans run under
                ie_ex; kept so that an unobservable pair would still be recorded.
  payload       payload-effect check, one session per Trojan rather than per logical
                module: clean module vs Trojan module, trojan_active cut free, cover
                "some output differs" (metrics.analysis.payload_check).

All runs use only JasperGold commands already used in the AutoTrans scripts (inputs/bec/tcl),
except the ones in UNVERIFIED_COMMANDS, whose help text the smoke test prints. The two that matter for every run:
  * set_prove_time_limit  inside 'catch'; on failure a warning is printed and the run
    continues without a limit. Limit from TES_TIME_LIMIT (seconds; default below;
    0 disables).
  * stopat                trigger_free and payload only. On failure the script prints
    a line starting with ERROR and exits before prove, so the parser finds no report
    and records 'error'. A failed cut must never turn into a plain run.

Outputs (all paths relative to the repo root; <tag> see above):
  jasper/tes/generated<tag>/<mode>/<m>/<run>.tcl
  jasper/tes/generated<tag>/payload/<R>/<run>.tcl, payload/plan.csv
  jasper/tes/generated<tag>/compile_check.tcl      analyze+elaborate of all variants
  jasper/tes/generated<tag>/plan.csv               one row per (mode, module, Trojan)
  jasper/tes/run_tes<tag>.sh                       runner (all runs, sequential)
  jasper/tes/smoke_tes.tcl                         smoke test (csr; shared by all roots)
  build/tes_variants<tag>/*.sv                     retargeted bind/wrapper copies, payload miters
  build/tes_smoke/*.sv                             files used by the smoke test

Run:  python3 -m metrics.analysis.tes_gen [--trojan-root DIR | --repaired] [--trigger-cut counters|trojan_active]
"""
import csv
import io
import re
import sys

from metrics.common import paths, tclgen
from metrics.common.svtext import clean

from . import payload_check, trojan_audit, trojan_root

DEFAULT_LAYOUT = trojan_root.DEFAULT
GEN_DIR = DEFAULT_LAYOUT.gen_dir
VAR_DIR = DEFAULT_LAYOUT.var_dir
RAW = DEFAULT_LAYOUT.raw
RUNNER = DEFAULT_LAYOUT.runner
SMOKE = "jasper/tes/smoke_tes.tcl"
SMOKE_BUILD = "build/tes_smoke"
COMPILE = DEFAULT_LAYOUT.compile_tcl
PLAN = DEFAULT_LAYOUT.plan_csv

MODES = ("clean", "plain", "trigger_free", "notobs_ctrl")
MAIN_MODE = "trigger_free"          # measures payload detection, independent of trigger depth
REPORTED_MODES = ("trigger_free", "plain")
MODE_LABELS = {
    "trigger_free": "trigger_free (MAIN result, decision 3 of 21 Oct 2026: trigger abstracted by stopat, "
                    "payload may act in any cycle)",
    "plain": "plain (real trigger as written; reported beside the main trigger_free result)",
    "clean": "clean (control on unmodified RTL)",
    "notobs_ctrl": "notobs_ctrl (optional control; Trojan not elaborated under the top)",
}
DEFAULT_TIME_LIMIT_S = {"clean": 600, "plain": 600, "trigger_free": 1800, "notobs_ctrl": 600,
                        "smoke": 120}

# Smoke test: csr with a Trojan that has a payload (audit: payload_present=1, no compile
# risk, meets the repair contract). Taken from the original root so the smoke test can
# run before any repaired file exists.
SMOKE_MODULE = "csr"
SMOKE_TROJAN = "rtl/ibex/trojaned_security_modules/ibex_cs_registers/ibex_cs_registers_trojan_Privilege.sv"

UNVERIFIED_COMMANDS = [
    ("set_prove_time_limit <N>s", "global prove time limit (plain/clean/trigger_free/payload/smoke); inside catch"),
    ("stopat <signal>", "trigger_free: cut trojan_active or the trigger counters; payload: cut "
                        "u_trj.trojan_active (hierarchical name)"),
    ("help <command>", "smoke test only; prints the syntax of each command used"),
    ("several clear -all / analyze / elaborate cycles in one session",
     "compile_check.tcl and smoke_tes.tcl (also foundation item 3)"),
    ("catch {analyze ...} / catch {elaborate ...} returning 1 on an HDL error",
     "compile_check.tcl; the parser also scans the log for ERROR lines"),
    ("Tcl 'open/puts/close' file writing and 'info exists ::env(...)'", "core Tcl, not JasperGold"),
] + [(a, b) for a, b in payload_check.UNVERIFIED]


def _L(layout):
    return layout or DEFAULT_LAYOUT


def stage_of(mode, layout=None):
    return f"{_L(layout).stage}/{mode}"


def raw_dir(mode, m, layout=None):
    return f"{_L(layout).raw}/{mode}/{m}"


def run_name(mode, m, tid, layout=None):
    return f"{mode}{_L(layout).tag}__{m}__{tid}"


def report_path(mode, m, tid, layout=None):
    return f"{raw_dir(mode, m, layout)}/{tid}_results.txt"


def log_path(mode, m, tid, layout=None):
    return f"{raw_dir(mode, m, layout)}/{run_name(mode, m, tid, layout)}.log"


def tcl_path(mode, m, tid, layout=None):
    return f"{_L(layout).gen_dir}/{mode}/{m}/{run_name(mode, m, tid, layout)}.tcl"


def time_limit_block(mode):
    lim = DEFAULT_TIME_LIMIT_S[mode]
    return (
        "\n# UNVERIFIED (not in the BEC scripts): global prove time limit, guarded by catch.\n"
        f"set tes_limit {lim}\n"
        "if {[info exists ::env(TES_TIME_LIMIT)]} { set tes_limit $::env(TES_TIME_LIMIT) }\n"
        "if {$tes_limit ne \"\" && $tes_limit ne \"0\"} {\n"
        "  if {[catch {set_prove_time_limit ${tes_limit}s} msg]} {\n"
        "    puts \"TES_WARNING set_prove_time_limit failed (run continues without a limit): $msg\"\n"
        "  } else { puts \"TES_INFO prove time limit ${tes_limit}s\" }\n"
        "}\n")


def stopat_block(signals, what="the Trojan trigger counters"):
    """Tcl that cuts each signal with stopat; any failure exits before prove (no report)."""
    lines = [f"\n# UNVERIFIED (not in the BEC scripts): cut {what}.",
             "# If stopat fails, the run must not fall back to a plain run: exit before prove."]
    for s in signals:
        lines.append(f"if {{[catch {{stopat {s}}} msg]}} {{ puts \"ERROR: TES stopat {s} failed: $msg\"; exit }}")
        lines.append(f"puts \"TES_INFO stopat {s}\"")
    return "\n".join(lines) + "\n"


def cut_description(cut):
    return ("the Trojan activation signal trojan_active (trigger-free)" if cut == "trojan_active"
            else "the Trojan trigger counters")


def insert_before_clock(pre, block):
    """Put a block right after 'elaborate' (before the clock/reset lines)."""
    lines = pre.splitlines()
    idx = next(i for i, ln in enumerate(lines) if ln.startswith("clock"))
    return "\n".join(lines[:idx] + block.strip("\n").splitlines() + lines[idx:]) + "\n"


def header(mode, m, tid, tcl, layout=None):
    L = _L(layout)
    root = "" if L.is_original else f" root={L.root}"
    return ("# GENERATED by metrics/analysis/tes_gen.py -- do not edit.\n"
            f"# TES mode={mode} module={m} trojan={tid}{root}\n"
            "# Run from the repo root:\n"
            f"#   bash jasper/run_jg.sh {stage_of(mode, L)} {m} {run_name(mode, m, tid, L)} {tcl}\n")


def _audit_by_id(layout=None):
    return {r["trojan"]: r for r in trojan_audit.audit_dir(_L(layout).root)}


def stopat_targets(m, v, audit_row, layout=None, cut=None):
    """Hierarchical names of the cut signals relative to the elaborated top."""
    cut = cut or _L(layout).trigger_cut
    if cut == "trojan_active":
        sigs = ["trojan_active"]
    else:
        sigs = [c for c in audit_row["trigger_counters"].split(";") if c]
    e = paths.load_modules()[m]
    if e["combinational"]:
        # PMP: the wrapper instantiates the Trojan module as u_dut (assertions/fpv/pmp_fpv.sv)
        return [f"u_dut.{c}" for c in sigs]
    return sigs


def retarget_copy_code_only(src_rel, pattern, new, dst_rel):
    """Like tclgen.retarget_copy, but matches inside comments are ignored.

    The ie bind file (assertions/final/ie_id_bind.sv, derived from
    assertions/translated/ie_bind.sv) has 'bind ibex_id_stage' in a comment (line 145)
    and in the real bind statement (line 231). tclgen.retarget_copy wants exactly one
    match in the raw text and raises. svtext.clean() blanks comments but keeps offsets,
    so a match position in the cleaned text is the same position in the raw text.
    Exactly one code match is required.
    """
    raw = paths.read_text(src_rel)
    cl = clean(raw)
    ms = list(re.finditer(pattern, cl))
    if len(ms) != 1:
        raise ValueError(f"{src_rel}: expected exactly 1 code match of {pattern!r}, found {len(ms)}")
    m = ms[0]
    rep = m.expand(new)
    out = raw[:m.start()] + rep + raw[m.end():]
    paths.write_text(dst_rel, out)
    return dst_rel


def variant_method(v):
    """'tclgen' if tclgen's retarget applies (exactly one raw match), else 'code_only_fallback'."""
    r = v["retarget"]
    if not r:
        return "tclgen"
    n = len(re.findall(r["pattern"], paths.read_text(r["file"])))
    return "tclgen" if n == 1 else "code_only_fallback"


def write_variant(v, var_dir=VAR_DIR):
    """Write the variant files with tclgen; fall back to retarget_copy_code_only if needed."""
    try:
        return tclgen.write_trojan_variant_files(v, out_dir=var_dir), "tclgen"
    except ValueError as exc:
        if "expected exactly 1 match" not in str(exc) or not v["retarget"]:
            raise
        r = v["retarget"]
        dst = f"{var_dir}/{r['out_name']}"
        retarget_copy_code_only(r["file"], r["pattern"], r["new"], dst)
        rep = dict(v["replace"])
        rep[r["file"]] = dst
        return rep, "code_only_fallback"


def build_plan(write_variants=True, layout=None):
    """Return the list of runs (dicts) and, optionally, write the variant SV copies."""
    L = _L(layout)
    mods = paths.load_modules()
    audit = _audit_by_id(L)
    runs = []
    for m in sorted(mods):
        e = mods[m]
        runs.append({"mode": "clean", "module": m, "trojan": "clean", "rtl_module": "", "category": "",
                     "file": "", "top": e["top"], "observable": 1, "required": 1, "available": 1,
                     "reason": "", "replace": {}, "stopat": []})
        for t0 in e["trojan_files"]:
            t = trojan_root.map_file(t0, L.root)
            info = tclgen.trojan_info(t0)          # id / rtl_module / category from the file name
            base = {"module": m, "trojan": info["id"], "rtl_module": info["rtl_module"],
                    "category": info["category"], "file": t}
            if not trojan_root.exists(t):
                for mode in ("plain", "trigger_free"):
                    runs.append(dict(base, mode=mode, top="", observable=1, required=1, available=0,
                                     reason=f"Trojan file missing: {t}", variant_method="",
                                     replace={}, stopat=[]))
                continue
            v = trojan_audit.variant(m, t)
            a = audit[v["id"]]
            if v["observable"]:
                if write_variants:
                    rep, how = write_variant(v, L.var_dir)
                else:
                    rep, how = dict(v["replace"]), variant_method(v)
                    if v["retarget"]:
                        rep[v["retarget"]["file"]] = f"{L.var_dir}/{v['retarget']['out_name']}"
                for mode in ("plain", "trigger_free"):
                    runs.append(dict(base, mode=mode, top=v["top"], observable=1, required=1,
                                     available=1, reason="", variant_method=how, replace=rep,
                                     stopat=stopat_targets(m, v, a, L) if mode == "trigger_free" else []))
            else:
                # not observable: optional control run, only the RTL file replaced
                runs.append(dict(base, mode="notobs_ctrl", top=e["top"], observable=0, required=0,
                                 available=1, reason=v["reason"],
                                 replace={v["original_file"]: v["trojan"]}, stopat=[]))
    return runs


def gen_run_tcl(r, layout=None):
    L = _L(layout)
    mode, m, tid = r["mode"], r["module"], r["trojan"]
    tcl = tcl_path(mode, m, tid, L)
    txt = header(mode, m, tid, tcl, L)
    pre = tclgen.preamble(m, replace=r["replace"] or None, top=r["top"])
    if mode == "trigger_free":
        if not r["stopat"]:
            raise ValueError(f"{tid}: no trigger counter found for trigger_free mode")
        pre = insert_before_clock(pre, stopat_block(r["stopat"], cut_description(L.trigger_cut)))
    txt += pre
    txt += "puts \"TES_INFO AQS_ROOT = $::AQS_ROOT\"\n"
    txt += time_limit_block(mode)
    txt += tclgen.prove_and_report(report_path(mode, m, tid, L))
    txt += "exit\n"
    return tcl, txt


def gen_compile_check(runs, layout=None):
    """One session: analyze + elaborate every distinct (module, Trojan) variant, no prove."""
    L = _L(layout)
    out = ["# GENERATED by metrics/analysis/tes_gen.py -- do not edit.",
           "# Compile check of every TES variant (analyze + elaborate only, no prove).",
           f"#   bash jasper/run_jg.sh {L.stage}/compile all compile_check{L.tag} {L.compile_tcl}",
           f"# Summary file (core Tcl): {L.raw}/compile/compile_summary.txt",
           "source jasper/common/paths.tcl",
           f"set fh [open \"$::AQS_ROOT/{L.raw}/compile/compile_summary.txt\" w]"]
    seen = set()
    for r in runs:
        if r["mode"] not in ("plain", "notobs_ctrl", "clean") or not r.get("available", 1):
            continue
        key = (r["module"], r["trojan"])
        if key in seen:
            continue
        seen.add(key)
        pre = tclgen.preamble(r["module"], replace=r["replace"] or None, top=r["top"]).splitlines()
        body = [ln for ln in pre if ln.strip() and not ln.startswith("source ")]
        tag = f"{r['module']} {r['trojan']}"
        out.append("")
        out.append(f"puts \"TES_COMPILE_BEGIN {tag}\"")
        out.append("set rc [catch {")
        out += ["  " + ln for ln in body if not ln.startswith(("clock", "reset"))]
        out.append("} msg]")
        out.append(f"puts \"TES_COMPILE_END {tag} rc=$rc\"")
        out.append(f"if {{$rc}} {{ puts \"TES_COMPILE_MSG {tag} $msg\" }}")
        out.append(f"puts $fh \"{tag} $rc\"")
    out += ["", "close $fh", "exit", ""]
    return "\n".join(out)


def smoke_parts():
    """Return (smoke Tcl text, {build path: SV text}, variant); the same for every root."""
    m = SMOKE_MODULE
    v = trojan_audit.variant(m, SMOKE_TROJAN)
    rep = dict(v["replace"])
    bind_copy = f"{SMOKE_BUILD}/{v['retarget']['out_name']}"
    rep[v["retarget"]["file"]] = bind_copy
    a = _audit_by_id(DEFAULT_LAYOUT)[v["id"]]
    ctrs = stopat_targets(m, v, a, cut="counters")
    act = stopat_targets(m, v, a, cut="trojan_active")
    lim = DEFAULT_TIME_LIMIT_S["smoke"]
    # payload-effect miter on the same Trojan
    pe = next(e for e in payload_check.build_plan(DEFAULT_LAYOUT) if e["trojan"] == v["id"])
    pe_sv_txt, _outs = payload_check.gen_miter(pe)
    pe_sv = f"{SMOKE_BUILD}/pe_{v['id']}.sv"
    _p, pe_tcl = payload_check.gen_tcl(pe, DEFAULT_LAYOUT, sv=pe_sv,
                                       report=f"{RAW}/smoke/csr/smoke_payload_results.txt")
    pe_body = "\n".join(ln for ln in pe_tcl.splitlines()
                        if not ln.startswith("#") and ln.strip() != "exit")
    pe_body = re.sub(r"^set tes_limit \d+$", f"set tes_limit {lim}", pe_body, flags=re.M)
    cmds = "analyze elaborate clock reset prove report stopat set_prove_time_limit"
    lines = ["# GENERATED by metrics/analysis/tes_gen.py -- do not edit.",
             "# TES smoke test (module csr, Trojan " + v["id"] + "). Run from the repo root AFTER",
             "#   python3 -m metrics.analysis.tes_gen        (any --trojan-root; writes " + SMOKE_BUILD + "/)",
             "#   bash jasper/run_jg.sh tes/smoke csr smoke_tes " + SMOKE,
             "# 1. help text of every command used by the TES scripts (BEC ones and UNVERIFIED ones)",
             f"foreach c {{{cmds}}} {{",
             "  puts \"==== help $c\"",
             "  if {[catch {help $c} msg]} { puts \"help $c failed: $msg\" } else { puts $msg }",
             "}",
             "# 2. plain run with a short time limit (expected: affected assertions undetermined, others proven)"]
    pre = tclgen.preamble(m, replace=rep, top=v["top"])
    lines.append(pre.rstrip("\n"))
    lines.append("puts \"TES_INFO AQS_ROOT = $::AQS_ROOT\"")
    lines.append(f"if {{[catch {{set_prove_time_limit {lim}s}} msg]}} {{ puts \"TES_WARNING set_prove_time_limit failed: $msg\" }}")
    lines.append(tclgen.prove_and_report(f"{RAW}/smoke/csr/smoke_plain_results.txt").strip("\n"))
    lines.append("# 3. trigger-free run, cut 'counters' (stopat on the trigger counter) in the same session")
    lines.append(insert_before_clock(pre, stopat_block(ctrs)).rstrip("\n"))
    lines.append(f"if {{[catch {{set_prove_time_limit {lim}s}} msg]}} {{ puts \"TES_WARNING set_prove_time_limit failed: $msg\" }}")
    lines.append(tclgen.prove_and_report(f"{RAW}/smoke/csr/smoke_trigger_free_results.txt").strip("\n"))
    lines.append("# 4. trigger-free run, cut 'trojan_active' (the default)")
    lines.append(insert_before_clock(pre, stopat_block(act, cut_description("trojan_active"))).rstrip("\n"))
    lines.append(f"if {{[catch {{set_prove_time_limit {lim}s}} msg]}} {{ puts \"TES_WARNING set_prove_time_limit failed: $msg\" }}")
    lines.append(tclgen.prove_and_report(f"{RAW}/smoke/csr/smoke_trigger_free_active_results.txt").strip("\n"))
    lines.append("# 5. payload-effect check (clean vs Trojan copy, stopat u_trj.trojan_active, covers)")
    lines.append("#    expected: pe_cover_diff covered, pe_never_diff cex, pe_gated proven, pe_cover_active covered")
    lines.append(pe_body.strip("\n"))
    lines.append("exit")
    return "\n".join(lines) + "\n", {bind_copy: None, pe_sv: pe_sv_txt}, v


def gen_smoke():
    return smoke_parts()[0]


def write_smoke_build():
    """Write the build/ files the smoke test analyzes (bind copy, payload miter)."""
    _txt, deps, v = smoke_parts()
    r = v["retarget"]
    for p, txt in deps.items():
        if txt is None:
            try:
                tclgen.retarget_copy(r["file"], r["pattern"], r["new"], p)
            except ValueError:
                retarget_copy_code_only(r["file"], r["pattern"], r["new"], p)
        else:
            paths.write_text(p, txt)
    return sorted(deps)


def _cli_args(L):
    args = []
    if not L.is_original:
        args += ["--trojan-root", L.root]
    if L.trigger_cut != trojan_root.default_trigger_cut(L.root):
        args += ["--trigger-cut", L.trigger_cut]
    return (" " + " ".join(args)) if args else ""


def gen_runner(runs, layout=None, payload_entries=None):
    L = _L(layout)
    by_mode = {}
    for r in runs:
        if r.get("available", 1):
            by_mode.setdefault(r["mode"], []).append(r)
    n_missing = len({r["trojan"] for r in runs if not r.get("available", 1)})
    pe = payload_entries if payload_entries is not None else []
    n_pe = sum(e["available"] for e in pe)
    script = L.runner
    args = _cli_args(L)
    lines = [
        "#!/usr/bin/env bash",
        "# GENERATED by metrics/analysis/tes_gen.py -- do not edit.",
        f"# TES runner for Trojan root {L.root}. Run from anywhere; it changes to the repo root.",
        f"#   bash {script} smoke         1 run  (csr; help + plain + 2 trigger-free + payload check)",
        f"#   bash {script} compile       1 run  (analyze+elaborate of all variants, no prove)",
        f"#   bash {script} clean         {len(by_mode.get('clean', []))} runs (clean controls, one per module)",
        f"#   bash {script} trigger_free  {len(by_mode.get('trigger_free', []))} runs (MAIN result; stopat cut: {L.trigger_cut})",
        f"#   bash {script} plain         {len(by_mode.get('plain', []))} runs (real trigger; reported beside trigger_free)",
        f"#   bash {script} payload       {n_pe} runs (payload-effect check, one per Trojan file)",
        f"#   bash {script} notobs_ctrl   {len(by_mode.get('notobs_ctrl', []))} runs (OPTIONAL: Trojans not elaborated under the top)",
        f"#   bash {script} all           clean + trigger_free + plain",
        f"#   bash {script} parse         only parse the raw reports",
        "# Env: JG_BIN (default jg), TES_TIME_LIMIT (seconds, per run; 0 = none),",
        "#      TES_ONLY_MODULE (e.g. csr) to restrict a mode to one logical module.",
        f"# Trojan files missing under the root (no script generated): {n_missing}",
        "set -u",
        'cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 2',
        "PY=${PYTHON:-python3}",
        "MODE=${1:-}",
        'if [ -z "$MODE" ]; then sed -n "3,15p" "$0"; exit 2; fi',
        f"$PY -m metrics.analysis.tes_gen{args} >/dev/null || {{ echo 'tes_gen failed' >&2; exit 2; }}",
        f"mkdir -p {L.raw}/compile",
        f"FAILED={L.raw}/failed_runs.txt",
        "run() {  # stage module run tcl",
        '  if [ -n "${TES_ONLY_MODULE:-}" ] && [ "$2" != "$TES_ONLY_MODULE" ]; then return 0; fi',
        '  bash jasper/run_jg.sh "$1" "$2" "$3" "$4"',
        "  rc=$?",
        '  if [ "$rc" != "0" ]; then echo "$(date +%F_%T) $3 rc=$rc" >> "$FAILED"; fi',
        "}",
    ]
    for mode in ("clean", "plain", "trigger_free", "notobs_ctrl"):
        lines.append(f"do_{mode}() {{")
        for r in by_mode.get(mode, []):
            lines.append(f"  run {stage_of(mode, L)} {r['module']} {run_name(mode, r['module'], r['trojan'], L)} "
                         f"{tcl_path(mode, r['module'], r['trojan'], L)}")
        lines.append("  :")
        lines.append("}")
    lines += payload_check.runner_lines(pe, L)
    lines += [
        'case "$MODE" in',
        f"  smoke)        run tes/smoke csr smoke_tes {SMOKE} ;;",
        f"  compile)      run {L.stage}/compile all compile_check{L.tag} {L.compile_tcl} ;;",
        "  clean)        do_clean ;;",
        "  trigger_free) do_trigger_free ;;",
        "  plain)        do_plain ;;",
        "  payload)      do_payload ;;",
        "  notobs_ctrl)  do_notobs_ctrl ;;",
        "  all)          do_clean; do_trigger_free; do_plain ;;",
        "  parse)        : ;;",
        '  *) echo "unknown mode $MODE" >&2; exit 2 ;;',
        "esac",
        'if [ "$MODE" = "payload" ] || [ "$MODE" = "parse" ]; then',
        f"  $PY -m metrics.analysis.payload_check --parse{args}",
        "fi",
        'if [ "$MODE" != "smoke" ] && [ "$MODE" != "compile" ] && [ "$MODE" != "payload" ]; then',
        f"  $PY -m metrics.analysis.tes_parse --allow-incomplete{args}",
        "fi",
        "",
    ]
    return "\n".join(lines)


PLAN_COLUMNS = ["mode", "module", "trojan", "rtl_module", "category", "file", "top", "observable",
                "required", "stopat", "variant_method", "tcl", "run_name", "report", "reason",
                "available", "trojan_root", "trigger_cut"]


def plan_csv(runs, layout=None):
    L = _L(layout)
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=PLAN_COLUMNS, lineterminator="\n")
    w.writeheader()
    for r in runs:
        av = r.get("available", 1)
        w.writerow({"mode": r["mode"], "module": r["module"], "trojan": r["trojan"],
                    "rtl_module": r["rtl_module"], "category": r["category"], "file": r["file"],
                    "top": r["top"], "observable": r["observable"], "required": r["required"],
                    "stopat": ";".join(r["stopat"]), "variant_method": r.get("variant_method", ""),
                    "tcl": tcl_path(r["mode"], r["module"], r["trojan"], L) if av else "",
                    "run_name": run_name(r["mode"], r["module"], r["trojan"], L),
                    "report": report_path(r["mode"], r["module"], r["trojan"], L), "reason": r["reason"],
                    "available": av, "trojan_root": L.root,
                    "trigger_cut": L.trigger_cut if r["mode"] == "trigger_free" else ""})
    return buf.getvalue()


def counts(runs):
    c = {}
    for r in runs:
        if r.get("available", 1):
            c[r["mode"]] = c.get(r["mode"], 0) + 1
    return c


def generate_all(write=True, layout=None):
    """Return (runs, {path: text}) for one Trojan root; write the files when write=True."""
    L = _L(layout)
    runs = build_plan(write_variants=write, layout=L)
    files = {}
    for r in runs:
        if not r.get("available", 1):
            continue
        p, txt = gen_run_tcl(r, L)
        files[p] = txt
    files[L.compile_tcl] = gen_compile_check(runs, L)
    files[SMOKE] = gen_smoke()
    pe_entries, pe_files, _sv = payload_check.generate(L, write=write)
    files.update(pe_files)
    files[L.runner] = gen_runner(runs, L, pe_entries)
    files[L.plan_csv] = plan_csv(runs, L)
    if write:
        for p, txt in files.items():
            paths.write_text(p, txt)
        write_smoke_build()
    return runs, files


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    L = trojan_root.layout_from_argv(argv)
    runs, files = generate_all(write=True, layout=L)
    c = counts(runs)
    miss = sorted({r["trojan"] for r in runs if not r.get("available", 1)})
    print(f"TES plan for {L.root} (trigger cut {L.trigger_cut}): {len(runs)} rows; "
          + ", ".join(f"{k}={v}" for k, v in sorted(c.items())))
    print(f"  main mode {MAIN_MODE}; JasperGold runs clean + trigger_free + plain: "
          f"{c.get('clean', 0) + c.get('trigger_free', 0) + c.get('plain', 0)}")
    if miss:
        print(f"  {len(miss)} Trojan file(s) missing under {L.root} (no script): {', '.join(miss)}")
    print(f"  wrote {len(files)} files under jasper/tes/ and {L.var_dir}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
