"""Generate the JasperGold runs that re-measure AER and SAPC AFTER the gap-closing round.

    py -3 -m metrics.aqrs_gapclose.gen

Same machinery as metrics/aqrs_refined/gen.py (read that first).  The bound property set is the
63 gap-closing properties with kept == 1 in results/ars/gapclose/gate.csv.  The committed bind
files assertions/refined/gapclose/*__gc.sv also hold the 15 dropped properties (cex on clean RTL,
or liveness); here they are cut out (kept-only copies under assertions/refined/gapclose_kept/):
only assert statements are removed, every assumption (gc_env_*, gc_F_* fairness) stays exactly as
it was when the gate proved the kept properties.  ibex_ex_block (all 6 dropped) and ibex_wb_stage
(no gap-closing property) are not run.

Runs (13):
  SAPC x 8  cf, do, eti, mt (ibex_controller), csr, ie, ma, pmp   [baseline binds + gc file]
  AER  x 5  ctrl (ibex_controller, ONE run shared by cf/do/eti/mt: same RTL, same gc file, same
            cone nets), csr, ie, ma, pmp                          [gc file only, as in aqrs_refined]
Before/after-spec figures are NOT re-run: the closure of the spec properties (results/aqrs_refined)
and the closure of the gc properties are independent (assertions do not constrain the design), so
the cumulative gap set is the union of the two closures (analyze.py).

Raw output: results/raw/aqrs_gapclose_{sapc,aer}/<module>/.
"""
import csv
import os
import re
import shutil
import sys

from metrics.common import paths, tclgen
from metrics.sapc import gen_sapc, model
from metrics.aqrs_refined import gen as RG

ROOT = paths.REPO_ROOT
OUT = "jasper/aqrs_gapclose"
STAGE_S, STAGE_A = "aqrs_gapclose_sapc", "aqrs_gapclose_aer"
SRC = "assertions/refined/gapclose"
KEPT_DIR = "assertions/refined/gapclose_kept"
GATE = "results/ars/gapclose/gate.csv"
PMP_WRAPPER = KEPT_DIR + "/ibex_pmp_fpv_gc.sv"
TOP_OF = {"cf": "ibex_controller", "do": "ibex_controller", "eti": "ibex_controller",
          "mt": "ibex_controller", "csr": "ibex_cs_registers", "ie": "ibex_id_stage",
          "ma": "ibex_load_store_unit", "pmp": "ibex_pmp"}
SAPC_MODS = ["cf", "do", "eti", "mt", "csr", "ie", "ma", "pmp"]
AER_RUNS = [("ctrl", "cf", "ibex_controller"), ("csr", "csr", "ibex_cs_registers"),
            ("ie", "ie", "ibex_id_stage"), ("ma", "ma", "ibex_load_store_unit"),
            ("pmp", "pmp", "ibex_pmp")]
GC_TOP_PMP = "spec_pmp_wrap"
# a gap-closing property name in a report row (never the gc_env / gc_F_ assumptions, never cov_gc_)
PROP_TCL_MATCH = "*.gc_*"


def kept_props():
    out = {}
    with open(paths.rpath(*GATE.split("/")), encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r["kept"] == "1":
                out.setdefault(r["top"], set()).add(r["prop"])
    return out


def all_props():
    out = {}
    with open(paths.rpath(*GATE.split("/")), encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            out.setdefault(r["top"], set()).add(r["prop"])
    return out


def filter_sv(text, drop):
    """Remove the statements `<label>: assert ... ;` of the dropped labels (may span lines)."""
    lines, out, i, n = text.split("\n"), [], 0, 0
    pat = re.compile(r"^\s*(?:if\s*\(.*\)\s*)?(%s)\s*:\s*assert\b" % "|".join(sorted(drop))) if drop else None
    while i < len(lines):
        ln = lines[i]
        if pat and pat.match(ln):
            while not lines[i].rstrip().endswith(";"):
                i += 1
            i += 1
            n += 1
            continue
        out.append(ln)
        i += 1
    return "\n".join(out), n


def write_kept_files():
    kept, allp = kept_props(), all_props()
    info = {}
    for top in sorted(set(TOP_OF.values())):
        drop = allp.get(top, set()) - kept.get(top, set())
        txt = paths.read_text(f"{SRC}/{top}__gc.sv")
        new, n = filter_sv(txt, drop)
        if n != len(drop):
            raise SystemExit(f"{top}: expected to drop {len(drop)} statements, dropped {n}: {sorted(drop)}")
        for p in kept.get(top, set()):                    # every kept label still present
            if not re.search(r"\b%s\s*:\s*assert\b" % re.escape(p), new):
                raise SystemExit(f"{top}: kept property {p} missing from filtered file")
        paths.write_text(f"{KEPT_DIR}/{top}__gc.sv", new)
        info[top] = (len(kept.get(top, set())), n)
    # pmp: baseline FPV wrapper + the gc assertion block (all_off renamed to avoid a clash)
    base = paths.read_text("assertions/fpv/pmp_fpv.sv")
    gc = paths.read_text(f"{KEPT_DIR}/ibex_pmp__gc.sv")
    body = gc[gc.index("wire all_off"):gc.rindex("endmodule")].replace("all_off", "gc_all_off")
    i = base.rindex("endmodule")
    paths.write_text(PMP_WRAPPER, base[:i] + "\n  // ---- gap-closing properties (aqrs_gapclose) ----\n  " + body + base[i:])
    return info


def gc_file(m):
    return f"{KEPT_DIR}/{TOP_OF[m]}__gc.sv"


def patch():
    orig_pre = tclgen.preamble

    def pre(m, **kw):
        if m in TOP_OF:
            if m == "pmp":
                kw["replace"] = {paths.load_modules()["pmp"]["bind_file"]: PMP_WRAPPER}
            else:
                kw["append"] = list(kw.get("append") or []) + [gc_file(m)]
        return orig_pre(m, **kw)
    tclgen.preamble = pre

    orig_cut = model.cut_nets
    ports = {m: RG.spec_ports(gc_file(m)) for m in TOP_OF if m != "pmp"}

    def cut(mm, s, cp, ci):
        nets = orig_cut(mm, s, cp, ci)
        if s.kind == "input" and mm.module in ports and s.name in ports[mm.module]:
            nets = [f"u_gc.{s.name}"] + nets          # keep the fail-wire copy last (SPV source)
        return nets
    model.cut_nets = cut
    # process-wide rebinding read by metrics.sapc.gen_sapc (generation only; see metrics.aqrs_out.targets)
    model.STAGE, model.BUILD_DIR, model.RAW_DIR = STAGE_S, OUT + "/sapc", f"results/raw/{STAGE_S}"


def gen_sapc_runs():
    syn = gen_sapc.load_syntax()
    mms = model.build_all(SAPC_MODS)
    lines = []
    for m, mm in mms.items():
        sessions = gen_sapc.all_sessions(mm)
        tcl = f"{OUT}/sapc/{m}_all.tcl"
        for s in sessions:
            paths.write_text(gen_sapc.manifest_path(m, s["session"]),
                             __import__("json").dumps(gen_sapc.manifest_of(s, tcl), indent=1) + "\n")
        paths.write_text(tcl, gen_sapc.combined_tcl(mm, sessions, syn))
        lines.append(f"bash jasper/run_jg.sh {STAGE_S} {m} sapc_{m}_all {tcl} < /dev/null > /dev/null")
        print(f"SAPC {m:4} sessions={len(sessions)}")
    return lines


def aer_tcl(label, m, top_rtl):
    e = paths.load_modules()[m]
    gcf = gc_file(m) if m != "pmp" else f"{KEPT_DIR}/ibex_pmp__gc.sv"
    files = [f for f in e["analyze_order"] if f != e["bind_file"]] + [gcf]
    top = GC_TOP_PMP if m == "pmp" else e["top"]
    assert not [f for f in files if f.startswith("assertions/") and f != gcf], files
    pre = tclgen.preamble(m, files=files, top=top).rstrip("\n").split("\n")
    body = "\n".join("  " + l if l else "" for l in pre)
    out = f"results/raw/{STAGE_A}/{label}"
    return f"""# GENERATED by metrics/aqrs_gapclose/gen.py -- do not edit.
#   bash jasper/run_jg.sh {STAGE_A} {label} aer_{label} {OUT}/aer/aer_{label}.tcl
# AER of the kept gap-closing properties of {top_rtl}: single-cycle cone extraction (jasper/aer/cone_bfs.tcl), then one stopat run per
# internal cone net.  Only the gap-closing file is bound (no baseline assertion in these runs).
{RG.cone_procs()}
set ::OUTDIR "{out}"

proc sess_setup {{}} {{
{body}
}}

sess_setup
file mkdir "$::AQS_ROOT/$::OUTDIR"
if {{[catch {{get_property_list -include {{type assert}}}} props]}} {{
  if {{[catch {{get_property_list}} props]}} {{ set props {{}} }}
}}
set props [clean_props $props]
set sp {{}}
foreach p $props {{
  if {{[string match {{{PROP_TCL_MATCH}}} $p] && ![string match {{*gc_env*}} $p] && ![string match {{*gc_F_*}} $p]}} {{ lappend sp $p }}
}}
puts "AERR PROPS {label} [llength $sp]"
if {{[catch {{do_module {label} $sp}} e]}} {{ puts "AERR MODULE_FAIL {label} :: $e" }}

set nets {{}}
if {{[catch {{
  set fh [open "$::AQS_ROOT/$::OUTDIR/{label}_cones.txt" r]
  foreach ln [split [read $fh] "\\n"] {{
    if {{[lindex $ln 0] eq "UNION"}} {{ set nets [lrange $ln 3 end] }}
  }}
  close $fh
}} e]}} {{ puts "AERR CONES UNREADABLE: $e" }}

foreach net $nets {{
  if {{[string match {{*_i}} $net]}} {{ continue }}
  set safe [regsub -all {{[^A-Za-z0-9_]}} $net _]
  if {{[catch {{
    sess_setup
    set lim 600
    if {{[info exists ::env(TES_TIME_LIMIT)]}} {{ set lim $::env(TES_TIME_LIMIT) }}
    catch {{set_prove_time_limit ${{lim}}s}}
    stopat $net
    prove -all
    report -results -force -file "$::AQS_ROOT/$::OUTDIR/aer__${{safe}}.txt"
  }} err]}} {{
    puts "AERR NET $net FAILED: $err"
  }} else {{
    puts "AERR NET $net DONE"
  }}
}}
exit
"""


def gen_aer_runs():
    lines = []
    for label, m, top_rtl in AER_RUNS:
        tcl = f"{OUT}/aer/aer_{label}.tcl"
        paths.write_text(tcl, aer_tcl(label, m, top_rtl))
        lines.append(f"bash jasper/run_jg.sh {STAGE_A} {label} aer_{label} {tcl} < /dev/null > /dev/null")
    return lines


def stage_upload():
    up = os.path.join(ROOT, "build", "aqrs_gapclose", "upload")
    if os.path.exists(up):
        shutil.rmtree(up)
    for src in (OUT, KEPT_DIR, "build/checkers"):
        shutil.copytree(os.path.join(ROOT, *src.split("/")), os.path.join(up, *src.split("/")))
    for dp, _d, fs in os.walk(up):          # JasperGold runs on Linux: LF endings
        for f in fs:
            if f.endswith((".tcl", ".sh", ".sv")):
                p = os.path.join(dp, f)
                b = open(p, "rb").read().replace(b"\r\n", b"\n")
                open(p, "wb").write(b)
    return up


def main():
    info = write_kept_files()
    print("kept/dropped per top:", info)
    patch()
    sapc = gen_sapc_runs()
    aer = gen_aer_runs()
    run = ["#!/usr/bin/env bash",
           "# GENERATED by metrics/aqrs_gapclose/gen.py.  Run from anywhere:  bash jasper/aqrs_gapclose/run_all.sh",
           f"# {len(sapc)} SAPC runs + {len(aer)} AER runs = {len(sapc) + len(aer)} JasperGold runs, sequential.",
           'cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 2'] + sapc + aer + ['echo "run_all.sh: finished"']
    paths.write_text(f"{OUT}/run_all.sh", "\n".join(run) + "\n")
    up = stage_upload()
    print(f"runs: SAPC {len(sapc)} + AER {len(aer)} = {len(sapc) + len(aer)}; staged {up}")


if __name__ == "__main__":
    sys.exit(main())
