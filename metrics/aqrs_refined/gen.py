"""Generate the JasperGold runs that re-measure SAPC (and AER) AFTER refinement.

    py -3 -m metrics.aqrs_refined.gen

Refined set = 68 baseline assertions + the 33 kept spec properties (results/ars/spec/gate.csv
and results/ars/spec6/gate.csv, kept==1; cs_registers from spec6).  No kept spec property sits
in ibex_controller, so cf/do/eti/mt are unchanged and are NOT re-run.  Re-run modules:
csr, ie, ie_ex, ma, ru, pmp  ->  6 SAPC runs + 6 AER runs = 12 JasperGold runs.

SAPC (mirror of metrics/sapc/gen_sapc.py, combined mode = one run per module):
  same sessions (base + one cut session per security signal), same TCL; the only differences
  are (a) the spec bind file is added to the analyze list (pmp: a copy of the pmp_fpv wrapper
  with the two spec assertions added, assertions/refined/aqrs/ibex_pmp_fpv_spec.sv) and
  (b) for an INPUT security signal the spec instance's copy u_spec.<s> is cut too.
  The spec properties are FPV-only here (no fail wire): W(s, P) = FPV of P on D_s, cex = path
  (the form the SAPC rule prefers; W_spv is an optional cross-check for the baseline only).

AER (same cone rule as the baseline, self-contained in ONE run per module): bind ONLY the spec
file, extract each spec property's single-cycle cone with the procs of jasper/aer/cone_bfs.tcl,
then one stopat session per internal cone net (names ending _i skipped: freeing an input is a
no-op), report per net.  AER(P) = guarded internal cone nets / internal cone nets.
Raw output: results/raw/aqrs_refined_{sapc,aer}/<module>/.
"""
import json
import os
import re
import shutil
import sys

from metrics.common import paths, tclgen
from metrics.sapc import gen_sapc, model

ROOT = paths.REPO_ROOT
OUT = "jasper/aqrs_refined"
STAGE_S, STAGE_A = "aqrs_refined_sapc", "aqrs_refined_aer"
PMP_WRAPPER = "assertions/refined/aqrs/ibex_pmp_fpv_spec.sv"
SPEC = {"csr": "assertions/refined/spec6/ibex_cs_registers__spec.sv",
        "ie": "assertions/refined/spec/ibex_id_stage__spec.sv",
        "ie_ex": "assertions/refined/spec/ibex_ex_block__spec.sv",
        "ma": "assertions/refined/spec/ibex_load_store_unit__spec.sv",
        "ru": "assertions/refined/spec/ibex_wb_stage__spec.sv",
        "pmp": "assertions/refined/spec/ibex_pmp__spec.sv"}
MODS = list(SPEC)
SPEC_TOP_PMP = "spec_pmp_wrap"


def spec_ports(rel):
    """Port names of the spec checker module (first module header)."""
    txt = re.sub(r"//[^\n]*", "", paths.read_text(rel))
    m = re.search(r"\bmodule\s+\w+[^(]*\((.*?)\)\s*;", txt, re.S)
    out = set()
    for seg in m.group(1).split(","):
        w = re.findall(r"[A-Za-z_]\w*", seg)
        if w:
            out.add(w[-1])
    return out


def write_pmp_wrapper():
    """Copy of assertions/fpv/pmp_fpv.sv with the spec block before the final endmodule."""
    base = paths.read_text("assertions/fpv/pmp_fpv.sv")
    spec = paths.read_text(SPEC["pmp"])
    body = spec[spec.index("wire all_off"):spec.rindex("endmodule")]
    i = base.rindex("endmodule")
    paths.write_text(PMP_WRAPPER, base[:i] + "\n  // ---- spec properties (aqrs_refined) ----\n  " + body + base[i:])


def patch():
    orig_pre = tclgen.preamble

    def pre(m, **kw):
        if m in SPEC:
            if m == "pmp":
                kw["replace"] = {paths.load_modules()["pmp"]["bind_file"]: PMP_WRAPPER}
            else:
                kw["append"] = list(kw.get("append") or []) + [SPEC[m]]
        return orig_pre(m, **kw)
    tclgen.preamble = pre

    orig_cut = model.cut_nets
    ports = {m: spec_ports(SPEC[m]) for m in SPEC if m != "pmp"}

    def cut(mm, s, cp, ci):
        nets = orig_cut(mm, s, cp, ci)
        if s.kind == "input" and mm.module in ports and s.name in ports[mm.module]:
            nets = [f"u_spec.{s.name}"] + nets      # keep the fail-wire copy last (SPV source)
        return nets
    model.cut_nets = cut
    # process-wide rebinding read by metrics.sapc.gen_sapc (generation only; see metrics.aqrs_out.targets)
    model.STAGE, model.BUILD_DIR, model.RAW_DIR = STAGE_S, OUT + "/sapc", f"results/raw/{STAGE_S}"


def gen_sapc_runs():
    syn = gen_sapc.load_syntax()
    mms = model.build_all(MODS)
    lines = []
    for m, mm in mms.items():
        sessions = gen_sapc.all_sessions(mm)
        tcl = f"{OUT}/sapc/{m}_all.tcl"
        for s in sessions:
            paths.write_text(gen_sapc.manifest_path(m, s["session"]),
                             json.dumps(gen_sapc.manifest_of(s, tcl), indent=1) + "\n")
        paths.write_text(tcl, gen_sapc.combined_tcl(mm, sessions, syn))
        lines.append(f"bash jasper/run_jg.sh {STAGE_S} {m} sapc_{m}_all {tcl} < /dev/null > /dev/null")
        print(f"SAPC {m:6} sessions={len(sessions)}")
    return lines


def cone_procs():
    t = paths.read_text("jasper/aer/cone_bfs.tcl")
    return t[:t.index("proc setup_and_run")]


def aer_tcl(m):
    e = paths.load_modules()[m]
    files = [f for f in e["analyze_order"] if f != e["bind_file"]] + [SPEC[m]]
    top = SPEC_TOP_PMP if m == "pmp" else e["top"]
    assert not [f for f in files if f.startswith("assertions/") and f != SPEC[m]], files
    pre = tclgen.preamble(m, files=files, top=top).rstrip("\n").split("\n")
    body = "\n".join("  " + l if l else "" for l in pre)
    out = f"results/raw/{STAGE_A}/{m}"
    return f"""# GENERATED by metrics/aqrs_refined/gen.py -- do not edit.
#   bash jasper/run_jg.sh {STAGE_A} {m} aer_{m} {OUT}/aer/aer_{m}.tcl
# AER of the kept spec properties of {m}: single-cycle cone extraction (jasper/aer/cone_bfs.tcl), then one stopat run per
# internal cone net.  Only the spec file is bound (no baseline assertion in these runs).
{cone_procs()}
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
  if {{[string match {{*spec_?_*}} $p] && ![string match {{*env*}} $p]}} {{ lappend sp $p }}
}}
puts "AERR PROPS {m} [llength $sp]"
if {{[catch {{do_module {m} $sp}} e]}} {{ puts "AERR MODULE_FAIL {m} :: $e" }}

set nets {{}}
if {{[catch {{
  set fh [open "$::AQS_ROOT/$::OUTDIR/{m}_cones.txt" r]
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
    for m in MODS:
        tcl = f"{OUT}/aer/aer_{m}.tcl"
        paths.write_text(tcl, aer_tcl(m))
        lines.append(f"bash jasper/run_jg.sh {STAGE_A} {m} aer_{m} {tcl} < /dev/null > /dev/null")
    return lines


def stage_upload():
    up = os.path.join(ROOT, "build", "aqrs_refined", "upload")
    if os.path.exists(up):
        shutil.rmtree(up)
    for src in (OUT, "assertions/refined/aqrs", "build/checkers"):
        shutil.copytree(os.path.join(ROOT, *src.split("/")), os.path.join(up, *src.split("/")))
    for dp, _d, fs in os.walk(up):          # JasperGold runs on Linux: LF endings
        for f in fs:
            if f.endswith((".tcl", ".sh", ".sv")):
                p = os.path.join(dp, f)
                b = open(p, "rb").read().replace(b"\r\n", b"\n")
                open(p, "wb").write(b)
    return up


def main():
    write_pmp_wrapper()
    patch()
    sapc = gen_sapc_runs()
    aer = gen_aer_runs()
    run = ["#!/usr/bin/env bash",
           "# GENERATED by metrics/aqrs_refined/gen.py.  Run from anywhere:  bash jasper/aqrs_refined/run_all.sh",
           f"# {len(sapc)} SAPC runs + {len(aer)} AER runs = {len(sapc) + len(aer)} JasperGold runs, sequential.",
           'cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 2'] + sapc + aer + ['echo "run_all.sh: finished"']
    paths.write_text(f"{OUT}/run_all.sh", "\n".join(run) + "\n")
    up = stage_upload()
    print(f"runs: SAPC {len(sapc)} + AER {len(aer)} = {len(sapc) + len(aer)}; staged {up}")


if __name__ == "__main__":
    sys.exit(main())
