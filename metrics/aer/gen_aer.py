"""Generate the JasperGold runs of the two-copy miter variant of AER, with an evasion budget
(C1) and a detection latency (C2).  The AER reported in the paper is the stopat variant
(metrics.aer.gen_coi); this miter flow is a cross-check and is not read by reproduce.py.

Design:

* Two-copy miter per logical module m: ``u_ref`` (the clean top) and ``u_dut``
  with identical inputs.  The intended property P is "every security output
  in O_M (config/security_outputs.json) of u_dut equals that of u_ref".
* Comparison outputs per tampered signal s, default variant 'excl': the checks
  of s compare O_M minus s (net aer_eqx_<s>; aer_eq when s is not in O_M), so a
  tamper that only changes s itself is not an evasion.  The variant 'strict'
  (s kept in O_M) is generated with --strict-om into separate files and runs
  ('<name>_strict') as an ablation.
* Test signal on a security signal s (a port of the top that assertion A
  references; clk_i/rst_ni are never tampered):  s_dut = s_own XOR aer_fv_s,
  where aer_fv_s is a free input of the miter, as wide as s.
    - s an input port:  XOR in the miter, on the net that feeds u_dut only.
    - s an output port (sequential modules): XOR inside a generated copy of the
      top module (aer_<m>_dut): every write of s is renamed to aer_drv_s and
      ``assign s = aer_drv_s ^ aer_fv_s`` is added, so every reader inside
      the module, the assertion and the comparison all see the tampered value.
    - PMP (combinational): pmp_req_err_o has no reader inside ibex_pmp (checked),
      so it is tampered at the instance boundary in the miter.
  No stopat / cut-point command is needed (all tampered signals are ports).
* "A stays silent" is the explicit failure wire of A (metrics/common/checkers.py
  conversion, re-instantiated on the u_dut side) made sticky:
  aer_fs_A = "A has failed at some cycle <= now".
* Budget levels (C1) are history monitors on aer_fv_s, not assumptions:
  L1 1 bit / 1 cycle, L2 1 bit / <=4 cycles, L3 2 bits / <=4 cycles,
  L4 any bits / <=8 cycles, L5 unbounded.  PMP: bits only (L1=L2, L4=L5).
* Targets.  The main 'history' mode uses no assumptions, so no target can
  constrain another; each target carries its own conditions:
    aer_sanity_eq                quiet_all                         |-> eq
    aer_sanity_nofail__A         quiet_all [&& past_valid]          |-> !fail_A
    aer_base__s__Lk              lv_k(s) && others_quiet(s)        |-> eq
    aer_t__A__s__Lk              lv_k(s) && others_quiet(s) && !fs_A |-> eq
    aer_dlat__A__s__Nn           others_quiet(s) && div_seen && age==n |-> fs_A   (C2)
  ``|->`` targets get JasperGold ':precondition1' covers (non-vacuity).
* 'am' mode (cross-check): one elaboration per assertion with
  ``assume property (A)`` on the u_dut side and targets aer_t__A__s__Lk with
  antecedent lv_k(s) && others_quiet(s).  It must agree with 'history'.

Usage, from the repo root (build/ is git-ignored, so regenerate before running JasperGold).
Add --strict-om to any --phase command for the strict ablation (s kept in O_M).
  python3 -m metrics.aer.gen_aer --phase aer [--modules do,csr]   phase A (10 sessions)
  python3 -m metrics.aer.gen_aer --phase c2  [--modules ...]      phase B (needs phase-A reports)
  python3 -m metrics.aer.gen_aer --phase am  [--modules do]       cross-check (literal assume)
  python3 -m metrics.aer.gen_aer --smoke                          rewrite jasper/aer/smoke*
  python3 -m metrics.aer.gen_aer --summary                        print target counts only
"""
import csv
import io
import json
import os
import re
import sys
from dataclasses import dataclass, field

from metrics.common import checkers, paths, tclgen
from metrics.common.assertions import load_checker_files
from metrics.common.jg_results import parse_report_file
from metrics.common.rtl_model import Design
from metrics.common.svtext import clean, find_matching, norm_ws

from .svports import classify_occurrences, internal_reads, parse_header

STAGE = "aer"
BUILD = "build/aer"
RAW = "results/raw/aer"
SMOKE_DIR = "jasper/aer/smoke"
SMOKE_TCL = "jasper/aer/smoke_aer.tcl"

# level -> (max popcount of aer_fv_s per cycle or None, max number of cycles with aer_fv_s != 0 or None)
LEVELS = {1: (1, 1), 2: (1, 4), 3: (2, 4), 4: (None, 8), 5: (None, None)}
ALL_LEVELS = (1, 2, 3, 4, 5)
# PMP is combinational: only the bit budget exists. run level -> levels it stands for
PMP_RUN_LEVELS = {1: (1, 2), 3: (3,), 5: (4, 5)}
DLAT_MAX = 8
DLAT_N = tuple(range(1, DLAT_MAX + 1))
RESET_SIGNALS = ("clk_i", "rst_ni")
# Default: the comparison outputs for tampered signal s are O_M minus s, so that changing
# s alone does not count as an evasion.  'strict' keeps s in O_M (ablation).
OM_VARIANTS = ("excl", "strict")
DEFAULT_OM_VARIANT = "excl"
OM_VARIANT_NOTE = {
    "excl": "comparison outputs for tampered signal s = O_M minus s (default)",
    "strict": "comparison outputs = all of O_M, s included (strict ablation)",
}
SAMPLED_FN_RE = re.compile(r"\$(past|rose|fell|stable|changed)\b")


class GenError(Exception):
    pass


def width_expr(type_text):
    """Bit width of a packed type as SV text: a number when it is obvious
    ('logic' -> 1, 'logic [31:0]' -> 32), otherwise '$bits(<type>)'."""
    t = norm_ws(type_text)
    if t in ("logic", "bit"):
        return "1"
    m = re.fullmatch(r"(?:logic|bit)\s*\[\s*(\d+)\s*:\s*(\d+)\s*\]", t)
    if m:
        return str(abs(int(m.group(1)) - int(m.group(2))) + 1)
    m = re.fullmatch(r"(?:logic|bit)\s*\[\s*([A-Za-z_]\w*)\s*-\s*1\s*:\s*0\s*\]", t)
    if m:
        return f"({m.group(1)})"
    return f"$bits({t})"


# Plan.

@dataclass
class TSig:
    name: str
    direction: str          # input | output
    type_text: str          # packed / element type text
    unpacked: str           # '' or '[N]'
    size: str               # '' or N (unpacked size expression)
    in_om: bool
    tamper_point: str       # miter_input | dut_copy_output | miter_output_boundary
    reads_live: list        # lines inside the top that read this port (live/unknown elaboration)
    used_by: list = field(default_factory=list)   # assertions that test this signal


@dataclass
class Plan:
    module: str
    top: str                # JasperGold top of the BEC run (ibex_pmp_fpv for pmp)
    rtl_top: str            # module that is duplicated (ibex_pmp for pmp)
    rtl_file: str
    combinational: bool
    header: object          # svports.Header of rtl_top
    om: list                # O_M port names
    assertions: list        # Assertion objects in file order
    tested: dict            # A -> [signal names]
    excluded: dict          # A -> [signals not tampered, with reason]
    sigs: dict              # name -> TSig (tampered signals, first-use order)
    checker: object         # CheckerFile
    conv: dict              # A -> checkers.convert() result
    rtl_files: list
    pmp_wrapper: object = None      # Header of ibex_pmp_fpv (params) for pmp
    pmp_overrides: str = ""         # '#(...)' of the wrapper's ibex_pmp instance
    om_variant: str = DEFAULT_OM_VARIANT    # 'excl' (default) or 'strict' (ablation)

    @property
    def suffix(self):
        """'' for the default variant, '_strict' for the ablation (file, run and module names)."""
        return "" if self.om_variant == DEFAULT_OM_VARIANT else f"_{self.om_variant}"

    @property
    def outs_tampered(self):
        return [s for s in self.sigs.values() if s.direction == "output"]

    @property
    def ins_tampered(self):
        return [s for s in self.sigs.values() if s.direction == "input"]

    @property
    def needs_dut_copy(self):
        return (not self.combinational) and bool(self.outs_tampered)

    @property
    def dut_module(self):
        return f"aer_{self.module}_dut" if self.needs_dut_copy else self.rtl_top

    def levels(self):
        return tuple(PMP_RUN_LEVELS) if self.combinational else ALL_LEVELS


def load_om(m):
    with open(paths.rpath("config", "security_outputs.json"), encoding="utf-8") as fh:
        return list(json.load(fh)["modules"][m]["O_M"])


def _pmp_overrides(wrapper_file):
    cl = clean(paths.read_text(wrapper_file))
    mm = re.search(r"\bibex_pmp\s*#\s*\(", cl)
    if not mm:
        raise GenError(f"{wrapper_file}: no 'ibex_pmp #(' instance")
    pc = find_matching(cl, mm.end() - 1)
    return "#(" + norm_ws(cl[mm.end():pc]) + ")"


def build_plan(m, om_variant=DEFAULT_OM_VARIANT):
    mods = paths.load_modules()
    if m not in mods:
        raise GenError(f"unknown module {m}")
    if om_variant not in OM_VARIANTS:
        raise GenError(f"om_variant {om_variant!r} must be one of {OM_VARIANTS}")
    e = mods[m]
    cf = load_checker_files()[m]
    comb = bool(e["combinational"])
    rtl_files = list(e["rtl_files_in_order"])
    design = Design(rtl_files)
    rtl_top = "ibex_pmp" if comb else e["top"]
    if rtl_top not in design.modules:
        raise GenError(f"{m}: {rtl_top} not defined in {rtl_files}")
    rtl_file = design.modules[rtl_top].file
    hdr = parse_header(rtl_file, rtl_top)
    elab = design.elaborate(rtl_top)
    om = load_om(m)
    for o in om:
        p = hdr.port(o)
        if p is None or p.direction != "output":
            raise GenError(f"{m}: O_M member {o} is not an output port of {rtl_top}")
    for p in hdr.ports:
        if p.direction == "inout":
            raise GenError(f"{m}: inout port {p.name} not supported")
    tested, excluded, sigs, conv = {}, {}, {}, {}
    port_types = {p.name: p.type_text for p in cf.ports}
    for a in cf.assertions:
        if "__" in a.name:
            raise GenError(f"assertion name {a.name} contains '__' (used as a label separator)")
        conv[a.name] = checkers.convert(a, {} if comb else port_types)
        t, x = [], []
        for s in a.signals:
            if s in RESET_SIGNALS:
                x.append(f"{s} (clock/reset: never tampered)")
                continue
            p = hdr.port(s)
            if p is None:
                raise GenError(f"{m}.{a.name}: signal {s} is not a port of {rtl_top}; "
                               f"the AER generator only tampers ports")
            if "__" in s:
                raise GenError(f"signal {s} contains '__'")
            t.append(s)
            if s not in sigs:
                size = p.unpacked_size()
                if size and not comb:
                    raise GenError(f"{m}: unpacked tampered port {s} in a sequential module")
                reads = [ln for ln, st in internal_reads(design, rtl_top, s, elab) if st != "dead"] \
                    if p.direction == "output" else []
                if p.direction == "input":
                    tp = "miter_input"
                elif comb:
                    if reads:
                        raise GenError(f"{m}: output {s} is read inside {rtl_top} at {reads}; "
                                       f"boundary tampering would not reach those readers")
                    tp = "miter_output_boundary"
                else:
                    tp = "dut_copy_output"
                sigs[s] = TSig(s, p.direction, p.type_text, p.unpacked, size, s in om, tp, reads)
            sigs[s].used_by.append(a.name)
        tested[a.name] = t
        excluded[a.name] = x
    pw, povr = None, ""
    if comb:
        pw = parse_header(e["bind_file"], e["top"])
        povr = _pmp_overrides(e["bind_file"])
        decl_names = [d[1] for d in cf.pmp_decls]
        for p in hdr.ports:
            if p.name not in decl_names:
                raise GenError(f"pmp: ibex_pmp port {p.name} is not a free variable of the wrapper")
    return Plan(m, e["top"], rtl_top, rtl_file, comb, hdr, om, list(cf.assertions), tested,
                excluded, sigs, cf, conv, rtl_files, pw, povr, om_variant)


def om_for(plan, s):
    """O_M ports compared when signal s is tampered: O_M minus s, or all of O_M for 'strict'."""
    if plan.om_variant == "strict":
        return list(plan.om)
    return [o for o in plan.om if o != s]


def eq_net(plan, s):
    """Equality net of the checks of tampered signal s."""
    if plan.om_variant == "strict" or s not in plan.om:
        return "aer_eq"
    return f"aer_eqx_{s}"


def ds_suffix(plan, s):
    """Suffix of the C2 first-divergence / age nets of signal s ('' = the full-O_M nets)."""
    return "" if eq_net(plan, s) == "aer_eq" else f"_x_{s}"


# Targets.

@dataclass
class Target:
    label: str
    kind: str               # sanity_eq | sanity_nofail | base | aer | dlat
    assertion: str = ""
    signal: str = ""
    level: int = 0          # run level (PMP: 1, 3, 5)
    n: int = -1             # dlat window
    stands_for: tuple = ()  # levels this run level stands for (PMP)


def lab_sanity_eq():
    return "aer_sanity_eq"


def lab_nofail(a):
    return f"aer_sanity_nofail__{a}"


def lab_base(s, k):
    return f"aer_base__{s}__L{k}"


def lab_aer(a, s, k):
    return f"aer_t__{a}__{s}__L{k}"


def lab_dlat(a, s, n):
    return f"aer_dlat__{a}__{s}__N{n}"


def parse_label(label):
    """Inverse of the lab_* functions: dict(kind, assertion, signal, level, n) or None."""
    lab = label.split(".")[-1].split(":")[0]
    if lab == "aer_sanity_eq":
        return {"kind": "sanity_eq", "assertion": "", "signal": "", "level": 0, "n": -1}
    parts = lab.split("__")
    try:
        if parts[0] == "aer_sanity_nofail" and len(parts) == 2:
            return {"kind": "sanity_nofail", "assertion": parts[1], "signal": "", "level": 0, "n": -1}
        if parts[0] == "aer_base" and len(parts) == 3 and parts[2].startswith("L"):
            return {"kind": "base", "assertion": "", "signal": parts[1], "level": int(parts[2][1:]), "n": -1}
        if parts[0] == "aer_t" and len(parts) == 4 and parts[3].startswith("L"):
            return {"kind": "aer", "assertion": parts[1], "signal": parts[2], "level": int(parts[3][1:]),
                    "n": -1}
        if parts[0] == "aer_dlat" and len(parts) == 4 and parts[3].startswith("N"):
            return {"kind": "dlat", "assertion": parts[1], "signal": parts[2], "level": 5,
                    "n": int(parts[3][1:])}
    except ValueError:
        return None
    return None


def _stands_for(plan, k):
    return PMP_RUN_LEVELS[k] if plan.combinational else (k,)


def targets_aer(plan, assertions=None, signals=None, levels=None, with_base=True, dlat=None):
    """Phase-A target list; the smoke test passes a subset."""
    lv = tuple(levels) if levels else plan.levels()
    asel = [a for a in plan.assertions if assertions is None or a.name in assertions]
    out = [Target(lab_sanity_eq(), "sanity_eq")]
    for a in asel:
        if plan.conv[a.name]["ok"]:
            out.append(Target(lab_nofail(a.name), "sanity_nofail", a.name))
    used = []
    for a in asel:
        for s in plan.tested[a.name]:
            if (signals is None or s in signals) and s not in used:
                used.append(s)
    if with_base:
        for s in used:
            for k in lv:
                out.append(Target(lab_base(s, k), "base", "", s, k, -1, _stands_for(plan, k)))
    for a in asel:
        if not plan.conv[a.name]["ok"]:
            continue
        for s in plan.tested[a.name]:
            if signals is not None and s not in signals:
                continue
            for k in lv:
                out.append(Target(lab_aer(a.name, s, k), "aer", a.name, s, k, -1, _stands_for(plan, k)))
    for (a, s), ns in (dlat or {}).items():
        for n in ns:
            out.append(Target(lab_dlat(a, s, n), "dlat", a, s, 5, n, (5,)))
    return out


def targets_am(plan, a_name, signals=None, levels=None):
    lv = tuple(levels) if levels else plan.levels()
    out = [Target(lab_sanity_eq(), "sanity_eq")]
    for s in plan.tested[a_name]:
        if signals is not None and s not in signals:
            continue
        for k in lv:
            out.append(Target(lab_aer(a_name, s, k), "aer", a_name, s, k, -1, _stands_for(plan, k)))
    return out


# SystemVerilog generation.

HDR = "// GENERATED by metrics/aer/gen_aer.py -- do not edit; regenerate instead.\n"


def gen_dut_copy(plan):
    """Copy of the top RTL file with the tampered outputs XOR-ed inside (aer_<m>_dut).

    Edits (positions from the comment-free text, which keeps raw offsets):
      1. module name -> aer_<m>_dut
      2. one extra input port per tampered output s:  input logic [W-1:0] aer_fv_s
         (W = width_expr(T): a number, (Param) or $bits(T))
      3. after the header:  typedef T aer_t_s;  T aer_drv_s;
                            assign s = aer_t_s'(aer_drv_s ^ aer_fv_s);
      4. every WRITE of s (statement-level assignment target or output connection of a
         sub-instance) is renamed to aer_drv_s; every READ of s is left unchanged.
    """
    if not plan.needs_dut_copy:
        return None, {}
    design = Design(plan.rtl_files)
    raw = paths.read_text(plan.rtl_file)
    hdr = plan.header
    cl = clean(raw)
    mname = re.compile(r"module\s+(\w+)").match(cl, hdr.module_kw_pos)
    if not mname or mname.group(1) != plan.rtl_top:
        raise GenError("module keyword position mismatch")
    edits = [(mname.start(1), mname.end(1), plan.dut_module)]
    counts = {}
    for s in plan.outs_tampered:
        occ = classify_occurrences(design, plan.rtl_top, s.name)
        w = [t for t, k in occ if k == "write"]
        if not w:
            raise GenError(f"{plan.module}: no write of output {s.name} found in {plan.rtl_top}")
        rl = [t.line for t, k in occ if k == "read"]
        wl = [t.line for t in w]
        inside = [ln for ln in rl if min(wl) < ln < max(wl)]
        counts[s.name] = {"writes": len(w), "reads": len(rl), "write_lines": wl,
                          "check": (f"read at {inside} lies between writes {min(wl)}..{max(wl)}: check that it is "
                                    f"not a read-after-write inside one always block") if inside else ""}
        for t in w:
            if raw[t.pos:t.pos + len(t.text)] != s.name:
                raise GenError(f"offset mismatch at {plan.rtl_file}:{t.line}")
            edits.append((t.pos, t.pos + len(t.text), f"aer_drv_{s.name}"))
    ports = "".join(f",\n  input logic [{width_expr(s.type_text)}-1:0] aer_fv_{s.name}"
                    for s in plan.outs_tampered)
    edits.append((hdr.ports_close, hdr.ports_close, ports + "\n"))
    body = ["", "", "  // ---- AER test-signal tap points (generated) ----"]
    for s in plan.outs_tampered:
        body += [f"  typedef {s.type_text} aer_t_{s.name};",
                 f"  aer_t_{s.name} aer_drv_{s.name};",
                 f"  assign {s.name} = aer_t_{s.name}'(aer_drv_{s.name} ^ aer_fv_{s.name});"]
    body.append("  // ---- end of AER tap points ----")
    edits.append((hdr.header_end, hdr.header_end, "\n".join(body) + "\n"))
    out = raw
    for a, b, txt in sorted(edits, key=lambda x: x[0], reverse=True):
        out = out[:a] + txt + out[b:]
    head = (HDR + f"// Copy of {plan.rtl_file} for the AER miter of logical module '{plan.module}'.\n"
            f"// Module renamed {plan.rtl_top} -> {plan.dut_module}. Tampered outputs (s = own value XOR "
            f"aer_fv_s): {', '.join(s.name for s in plan.outs_tampered)}.\n"
            f"// Every write of s is renamed aer_drv_s; reads are unchanged. Nothing else differs.\n")
    return head + out, counts


def _fail_module_name(m):
    return f"aer_{m}_failw"


def checker_param_list(cf):
    """Parameter port list '#( ... )' of the bind checker module, or '' if it has none.

    Copied verbatim from CheckerFile.header_text with comments removed.
    Example (ma): '#(\\n    parameter int unsigned MemDataWidth = 32\\n)'.
    Copied port types such as 'logic [MemDataWidth-1:0]' do not elaborate without it."""
    raw = cf.header_text
    cl = clean(raw)
    mk = re.match(r"\s*module\s+\w+\s*", cl)
    if not mk:
        raise GenError(f"{cf.path}: checker header does not start with 'module <name>'")
    pos = mk.end()
    mi = re.match(r"import\s+[\w:*,\s]+;\s*", cl[pos:])
    if mi:
        pos += mi.end()
    if not cl.startswith("#", pos):
        return ""
    po = cl.index("(", pos)
    pc = find_matching(cl, po)
    if pc < 0:
        raise GenError(f"{cf.path}: unbalanced parameter port list in the checker header")
    return cl[pos:pc + 1].strip()


def _checker_inst_params(plan):
    """Parameter overrides for u_fail/u_asm of a sequential module, or '' if none.

    Taken from the bind file's own '#(...)', e.g. '#(.MemDataWidth (MemDataWidth))'."""
    if not checker_param_list(plan.checker):
        return ""
    bp = plan.checker.bind_params
    if not bp:
        raise GenError(f"{plan.module}: checker {plan.checker.checker_module} has parameters but its bind "
                       f"statement passes none; refusing to guess the overrides")
    return bp + " "


def _seq_checker_head(plan):
    """'#(...) (' or '(' for a generated sequential checker-copy module."""
    pl = checker_param_list(plan.checker)
    return [pl + " ("] if pl else ["("]


def gen_failw(plan, names):
    """Fail-wire module for the u_dut side.

    Same logic as metrics/common/checkers.py, with each fail_<A> as an output
    port; no eq_/cov_ properties and no bind."""
    m = plan.module
    lines = [f"module {_fail_module_name(m)}", "  import ibex_pkg::*;"]
    if plan.combinational:
        lines += ["#(", "  parameter int unsigned PMPNumChan    = 2,",
                  "  parameter int unsigned PMPNumRegions = 4", ") ("]
        ports = [f"  input {t} {n}" + (f" {u}" if u else "") for (t, n, u) in plan.checker.pmp_decls]
    else:
        lines += _seq_checker_head(plan)
        ports = [f"  input {p.type_text} {p.name}" for p in plan.checker.ports]
    ports += [f"  output logic fail_{a}" for a in names]
    lines += [",\n".join(ports), ");"]
    # checker-local helper nets (ie_ex: is_branch_cmp, expected_decision), verbatim
    lines += checkers.local_logic_lines(plan.checker)
    for a in names:
        c = plan.conv[a]
        lines.append(f"  // {a} (form {c['form']})")
        lines += ["  " + d for d in c["decls"] if d != f"logic fail_{a};"]
        lines += ["  " + x for x in c["logic"]]
    lines += ["endmodule", ""]
    return "\n".join(lines)


def gen_assume_checker(plan, a_name):
    """'am' mode: a copy of A's property, used as an assumption on the u_dut side."""
    a = next(x for x in plan.assertions if x.name == a_name)
    name = f"aer_{plan.module}_asm__{a_name}"
    lines = [f"module {name}", "  import ibex_pkg::*;"]
    if plan.combinational:
        lines += ["#(", "  parameter int unsigned PMPNumChan    = 2,",
                  "  parameter int unsigned PMPNumRegions = 4", ") ("]
        ports = [f"  input {t} {n}" + (f" {u}" if u else "") for (t, n, u) in plan.checker.pmp_decls]
        lines += [",\n".join(ports), ");"]
        lines += ["  always_comb begin", f"    asm_{a_name}: assume ({a.body});", "  end"]
    else:
        lines += _seq_checker_head(plan)
        ports = [f"  input {p.type_text} {p.name}" for p in plan.checker.ports]
        lines += [",\n".join(ports), ");"]
        lines += checkers.local_logic_lines(plan.checker)
        lines += ["  " + ln for ln in a.property_text.splitlines()]
        lines.append(f"  asm_{a_name}: assume property ({a_name});")
    lines += ["endmodule", ""]
    return name, "\n".join(lines)


def _dut_view(plan, p):
    """Net that carries port p as seen on the u_dut side."""
    hp = plan.header.port(p)
    if hp is None:
        raise GenError(f"{plan.module}: checker port {p} is not a port of {plan.rtl_top}")
    if hp.direction == "output":
        return f"aer_dut_{p}"
    if p in plan.sigs:
        return f"aer_dut_{p}"
    return p


def _om_eq_lines(plan):
    lines, terms, term = [], [], {}
    for o in plan.om:
        p = plan.header.port(o)
        size = p.unpacked_size()
        if size:
            lines += [f"  logic [({size})-1:0] aer_eqv_{o};",
                      f"  for (genvar gi = 0; gi < ({size}); gi++) begin : g_aer_eqv_{o}",
                      f"    assign aer_eqv_{o}[gi] = (aer_dut_{o}[gi] == aer_ref_{o}[gi]);",
                      "  end"]
            term[o] = f"(&aer_eqv_{o})"
        else:
            term[o] = f"(aer_dut_{o} == aer_ref_{o})"
        terms.append(term[o])
    lines += ["  logic aer_eq, aer_div;",
              "  assign aer_eq  = " + "\n                 && ".join(terms) + ";",
              "  assign aer_div = !aer_eq;"]
    # a tampered signal s that is itself in O_M gets its own net comparing O_M minus s
    xs = [s for s in plan.sigs if eq_net(plan, s) != "aer_eq"]
    if xs:
        lines.append("  // comparison outputs of tampered signal s: O_M minus s")
    for s in xs:
        rest = [term[o] for o in om_for(plan, s)]
        lines += [f"  logic aer_eqx_{s};",
                  f"  assign aer_eqx_{s} = " + ("\n                 && ".join(rest) if rest else "1'b1") + ";"]
    return lines


def _budget_lines(plan, s):
    """Monitors of the test signal aer_fv_<s> (see LEVELS)."""
    n = s.name
    pc = (f"($countones(aer_fv_{n}) >= 3) ? 2'd3 : ($countones(aer_fv_{n}) == 2) ? 2'd2 : "
          f"($countones(aer_fv_{n}) == 1) ? 2'd1 : 2'd0")
    if plan.combinational:
        return [f"  // test signal aer_fv_{n} ({s.tamper_point})",
                f"  logic [1:0] aer_pc_{n};",
                f"  logic aer_quiet_{n}, aer_lv1_{n}, aer_lv3_{n}, aer_lv5_{n};",
                f"  assign aer_pc_{n}    = {pc};",
                f"  assign aer_quiet_{n} = (aer_fv_{n} == '0);",
                f"  assign aer_lv1_{n}   = (aer_pc_{n} <= 2'd1);",
                f"  assign aer_lv3_{n}   = (aer_pc_{n} <= 2'd2);",
                f"  assign aer_lv5_{n}   = 1'b1;"]
    return [f"  // test signal aer_fv_{n} ({s.tamper_point})",
            f"  logic       aer_nz_{n};",
            f"  logic [1:0] aer_pc_{n}, aer_mp_{n}, aer_mp_q_{n};",
            f"  logic [3:0] aer_cnt_{n}, aer_cnt_q_{n};",
            f"  assign aer_nz_{n}  = (aer_fv_{n} != '0);",
            f"  assign aer_pc_{n}  = {pc};",
            f"  assign aer_cnt_{n} = (aer_cnt_q_{n} == 4'd15) ? 4'd15 : (aer_cnt_q_{n} + {{3'd0, aer_nz_{n}}});",
            f"  assign aer_mp_{n}  = (aer_pc_{n} > aer_mp_q_{n}) ? aer_pc_{n} : aer_mp_q_{n};",
            f"  always_ff @(posedge clk_i or negedge rst_ni) begin",
            f"    if (!rst_ni) begin aer_cnt_q_{n} <= 4'd0; aer_mp_q_{n} <= 2'd0; end",
            f"    else begin aer_cnt_q_{n} <= aer_cnt_{n}; aer_mp_q_{n} <= aer_mp_{n}; end",
            f"  end",
            f"  logic aer_quiet_{n}, aer_lv1_{n}, aer_lv2_{n}, aer_lv3_{n}, aer_lv4_{n}, aer_lv5_{n};",
            f"  assign aer_quiet_{n} = (aer_cnt_{n} == 4'd0);",
            f"  assign aer_lv1_{n}   = (aer_mp_{n} <= 2'd1) && (aer_cnt_{n} <= 4'd1);",
            f"  assign aer_lv2_{n}   = (aer_mp_{n} <= 2'd1) && (aer_cnt_{n} <= 4'd4);",
            f"  assign aer_lv3_{n}   = (aer_mp_{n} <= 2'd2) && (aer_cnt_{n} <= 4'd4);",
            f"  assign aer_lv4_{n}   = (aer_cnt_{n} <= 4'd8);",
            f"  assign aer_lv5_{n}   = 1'b1;"]


def _quiet_lines(plan):
    names = list(plan.sigs)
    lines = ["  logic aer_quiet_all;",
             "  assign aer_quiet_all = " + (" && ".join(f"aer_quiet_{n}" for n in names) or "1'b1") + ";"]
    for n in names:
        others = [f"aer_quiet_{x}" for x in names if x != n]
        lines += [f"  logic aer_oq_{n};",
                  f"  assign aer_oq_{n} = " + (" && ".join(others) or "1'b1") + ";"]
    return lines


def _uses_sampled(a):
    return bool(SAMPLED_FN_RE.search(a.body))


def _seq_prop(label, ante, cons):
    return f"  {label}: assert property (@(posedge clk_i) disable iff (!rst_ni) ({ante}) |-> ({cons}));"


def _comb_prop(label, ante, cons):
    return f"    {label}: assert (!({ante}) || ({cons}));"


def _target_props(plan, targets, mode):
    by_name = {a.name: a for a in plan.assertions}
    out = []
    prop = _comb_prop if plan.combinational else _seq_prop
    for t in targets:
        if t.kind == "sanity_eq":
            out.append(prop(t.label, "aer_quiet_all", "aer_eq"))
        elif t.kind == "sanity_nofail":
            pv = " && aer_past_valid" if (not plan.combinational and _uses_sampled(by_name[t.assertion])) else ""
            out.append(prop(t.label, "aer_quiet_all" + pv, f"!aer_fail_{t.assertion}"))
        elif t.kind == "base":
            out.append(prop(t.label, f"aer_lv{t.level}_{t.signal} && aer_oq_{t.signal}", eq_net(plan, t.signal)))
        elif t.kind == "aer":
            if mode == "am":
                ante = f"aer_lv{t.level}_{t.signal} && aer_oq_{t.signal}"
            elif plan.combinational:
                ante = f"aer_lv{t.level}_{t.signal} && aer_oq_{t.signal} && !aer_fail_{t.assertion}"
            else:
                ante = f"aer_lv{t.level}_{t.signal} && aer_oq_{t.signal} && !aer_fs_{t.assertion}"
            out.append(prop(t.label, ante, eq_net(plan, t.signal)))
        elif t.kind == "dlat":
            if plan.combinational:
                raise GenError("C2 targets are not generated for the combinational PMP module")
            x = ds_suffix(plan, t.signal)
            out.append(prop(t.label, f"aer_oq_{t.signal} && aer_ds{x} && (aer_age{x} == 4'd{t.n})",
                            f"aer_fs_{t.assertion}"))
        else:
            raise GenError(f"unknown target kind {t.kind}")
    if plan.combinational:
        return ["  always_comb begin"] + out + ["  end"]
    return out


def miter_name(plan, mode, a_name=None):
    x = plan.suffix
    if mode == "am":
        return f"aer_{plan.module}_am{x}__{a_name}"
    if mode == "c2":
        return f"aer_{plan.module}_c2_miter{x}"
    if mode == "smoke":
        return f"aer_{plan.module}_smoke_miter{x}"
    return f"aer_{plan.module}_miter{x}"


def _inst_conns(plan, side):
    conns = []
    for p in plan.header.ports:
        if p.direction == "input":
            net = f"aer_dut_{p.name}" if (side == "dut" and p.name in plan.sigs) else p.name
        else:
            net = f"aer_{side}_{p.name}" if not (plan.combinational and side == "dut") else f"aer_raw_{p.name}"
        conns.append(f"    .{p.name}({net})")
    if side == "dut" and plan.needs_dut_copy:
        conns += [f"    .aer_fv_{s.name}(aer_fv_{s.name})" for s in plan.outs_tampered]
    return ",\n".join(conns)


def gen_miter(plan, targets, mode="history", a_name=None):
    """Miter module text for mode history | c2 | smoke | am."""
    m = plan.module
    name = miter_name(plan, mode, a_name)
    kinds = {t.kind for t in targets}
    need_fail = mode != "am" and (kinds & {"sanity_nofail", "aer", "dlat"})
    fail_names = []
    if need_fail:
        for t in targets:
            if t.assertion and t.assertion not in fail_names and t.kind != "base":
                fail_names.append(t.assertion)
    need_c2 = "dlat" in kinds
    L = []
    if plan.combinational:
        # PMP: like the BEC wrapper ibex_pmp_fpv, free signals are undriven variables
        L += [f"module {name}", "  import ibex_pkg::*;", "#("]
        L.append(",\n".join("  " + p.text for p in plan.pmp_wrapper.params))
        L += [");", "", "  // ---- free inputs (shared by u_ref and u_dut), as in assertions/fpv/pmp_fpv.sv"]
        L += [f"  {p.decl()};" for p in plan.header.ports if p.direction == "input"]
        L += ["", "  // ---- test signals (free, one per tampered signal)"]
        for s in plan.sigs.values():
            L.append(f"  typedef {s.type_text} aer_t_{s.name};")
            w = f"$bits(aer_t_{s.name})" + (f"*({s.size})" if s.size else "")
            L.append(f"  logic [{w}-1:0] aer_fv_{s.name};")
    else:
        needed = plan.header.params and [p for p in plan.header.params if p.name in _needed_param_names(plan)]
        L += [f"module {name}", "  import ibex_pkg::*;"]
        if needed:
            L += ["#(", ",\n".join("  " + p.text for p in needed), ")"]
        ports = [f"  {p.decl(direction='input')}" for p in plan.header.ports if p.direction == "input"]
        ports += [f"  input logic [{width_expr(s.type_text)}-1:0] aer_fv_{s.name}" for s in plan.sigs.values()]
        L += ["(", ",\n".join(ports), ");"]
        L += ["", "  // ---- typedefs of the tampered input ports"]
        L += [f"  typedef {s.type_text} aer_t_{s.name};" for s in plan.ins_tampered]
    L += ["", "  // ---- u_dut side of the tampered inputs: s_dut = s XOR aer_fv_s"]
    for s in plan.ins_tampered:
        if s.size:
            L += [f"  aer_t_{s.name} aer_dut_{s.name} [{s.size}];",
                  f"  for (genvar gi = 0; gi < ({s.size}); gi++) begin : g_aer_in_{s.name}",
                  f"    assign aer_dut_{s.name}[gi] = aer_t_{s.name}'({s.name}[gi] ^ "
                  f"aer_fv_{s.name}[gi*$bits(aer_t_{s.name}) +: $bits(aer_t_{s.name})]);",
                  "  end"]
        else:
            L += [f"  aer_t_{s.name} aer_dut_{s.name};",
                  f"  assign aer_dut_{s.name} = aer_t_{s.name}'({s.name} ^ aer_fv_{s.name});"]
    L += ["", "  // ---- outputs of the two copies"]
    for p in plan.header.ports:
        if p.direction != "output":
            continue
        L.append(f"  {p.decl(new_name='aer_ref_' + p.name)};")
        if plan.combinational:
            L.append(f"  {p.decl(new_name='aer_raw_' + p.name)};")
        L.append(f"  {p.decl(new_name='aer_dut_' + p.name)};")
    if plan.combinational:
        L += ["", "  // ---- u_dut side of the outputs (pmp: tampered at the boundary; no reader inside)"]
        for p in plan.header.ports:
            if p.direction != "output":
                continue
            size = p.unpacked_size()
            s = plan.sigs.get(p.name)
            if size:
                rhs = (f"aer_t_{p.name}'(aer_raw_{p.name}[gi] ^ aer_fv_{p.name}[gi*$bits(aer_t_{p.name}) +: "
                       f"$bits(aer_t_{p.name})])") if s else f"aer_raw_{p.name}[gi]"
                L += [f"  for (genvar gi = 0; gi < ({size}); gi++) begin : g_aer_out_{p.name}",
                      f"    assign aer_dut_{p.name}[gi] = {rhs};", "  end"]
            else:
                rhs = f"aer_t_{p.name}'(aer_raw_{p.name} ^ aer_fv_{p.name})" if s else f"aer_raw_{p.name}"
                L.append(f"  assign aer_dut_{p.name} = {rhs};")
    ovr = (plan.pmp_overrides + " ") if plan.combinational else ""
    L += ["", f"  // ---- the two copies (same inputs except the tampered ones)",
          f"  {plan.rtl_top} {ovr}u_ref (", _inst_conns(plan, "ref"), "  );",
          f"  {plan.dut_module} {ovr}u_dut (", _inst_conns(plan, "dut"), "  );"]
    if need_fail:
        conns = []
        if plan.combinational:
            for (_t, n, _u) in plan.checker.pmp_decls:
                conns.append(f"    .{n}({_dut_view(plan, n)})")
            par = "#(.PMPNumChan(PMPNumChan), .PMPNumRegions(PMPNumRegions)) "
        else:
            for p in plan.checker.ports:
                conns.append(f"    .{p.name}({p.name if p.name in RESET_SIGNALS else _dut_view(plan, p.name)})")
            par = _checker_inst_params(plan)
        conns += [f"    .fail_{a}(aer_fail_{a})" for a in fail_names]
        L += ["", "  // ---- explicit failure wires of the assertions, on the u_dut side",
              "  logic " + ", ".join(f"aer_fail_{a}" for a in fail_names) + ";",
              f"  {_fail_module_name(m)} {par}u_fail (", ",\n".join(conns), "  );"]
        if not plan.combinational:
            L.append("  // sticky: aer_fs_A = A has failed at some cycle <= now")
            for a in fail_names:
                L += [f"  logic aer_fs_q_{a}, aer_fs_{a};",
                      f"  assign aer_fs_{a} = aer_fs_q_{a} || aer_fail_{a};",
                      f"  always_ff @(posedge clk_i or negedge rst_ni) if (!rst_ni) aer_fs_q_{a} <= 1'b0; "
                      f"else aer_fs_q_{a} <= aer_fs_{a};"]
    if mode == "am":
        cname, _txt = gen_assume_checker(plan, a_name)
        if plan.combinational:
            conns = [f"    .{n}({_dut_view(plan, n)})" for (_t, n, _u) in plan.checker.pmp_decls]
            par = "#(.PMPNumChan(PMPNumChan), .PMPNumRegions(PMPNumRegions)) "
        else:
            conns = [f"    .{p.name}({p.name if p.name in RESET_SIGNALS else _dut_view(plan, p.name)})"
                     for p in plan.checker.ports]
            par = _checker_inst_params(plan)
        L += ["", f"  // ---- assertion {a_name} used as an ASSUMPTION on the u_dut side (literal brief)",
              f"  {cname} {par}u_asm (", ",\n".join(conns), "  );"]
    L += ["", "  // ---- security outputs O_M: " + ", ".join(plan.om)]
    L += _om_eq_lines(plan)
    L += ["", "  // ---- test-signal budget monitors (C1 levels)"]
    for s in plan.sigs.values():
        L += _budget_lines(plan, s)
    L += _quiet_lines(plan)
    if not plan.combinational:
        L += ["  // past_valid: 0 in the first cycle after reset (only for sanity of $past/$rose/$fell forms)",
              "  logic aer_past_valid;",
              "  always_ff @(posedge clk_i or negedge rst_ni) if (!rst_ni) aer_past_valid <= 1'b0; "
              "else aer_past_valid <= 1'b1;"]
    if need_c2:
        sfx = []
        for t in targets:
            if t.kind == "dlat" and ds_suffix(plan, t.signal) not in sfx:
                sfx.append(ds_suffix(plan, t.signal))
        for x in sfx:
            div = "aer_div" if not x else f"!{eq_net(plan, x[len('_x_'):])}"
            what = "O_M" if not x else f"O_M minus {x[len('_x_'):]}"
            L += ["", f"  // ---- C2: first divergence of {what} and its age (cycles since the first divergence)",
                  f"  logic aer_ds_q{x}, aer_ds{x};",
                  f"  logic [3:0] aer_age_q{x}, aer_age{x};",
                  f"  assign aer_ds{x}  = aer_ds_q{x} || {div};",
                  f"  assign aer_age{x} = aer_ds_q{x} ? aer_age_q{x} : 4'd0;",
                  "  always_ff @(posedge clk_i or negedge rst_ni) begin",
                  f"    if (!rst_ni) begin aer_ds_q{x} <= 1'b0; aer_age_q{x} <= 4'd0; end",
                  "    else begin",
                  f"      aer_ds_q{x}  <= aer_ds{x};",
                  f"      aer_age_q{x} <= aer_ds{x} ? ((aer_age{x} == 4'd15) ? 4'd15 : (aer_age{x} + 4'd1)) : 4'd0;",
                  "    end",
                  "  end"]
    L += ["", f"  // ---- targets ({len(targets)})"]
    L += _target_props(plan, targets, mode)
    L += ["", "endmodule", ""]
    return name, "\n".join(L), fail_names


def _needed_param_names(plan):
    from .svports import needed_params
    return {p.name for p in needed_params(plan.header, [p.type_text + " " + p.unpacked for p in plan.header.ports])}


def gen_sv_file(plan, targets, mode="history", a_names=None):
    """Complete SV file: fail-wire module (if needed) + miter(s) [+ assume checkers]."""
    parts = [HDR + f"// AER miter for logical module '{plan.module}', mode '{mode}'.\n"
                   f"// O_M variant '{plan.om_variant}': {OM_VARIANT_NOTE[plan.om_variant]}.\n"]
    if mode == "am":
        tops = []
        for a in a_names:
            tg = targets[a]
            cname, ctext = gen_assume_checker(plan, a)
            nm, text, _ = gen_miter(plan, tg, "am", a)
            parts += [ctext, text]
            tops.append(nm)
        return "\n".join(parts), tops
    nm, text, fails = gen_miter(plan, targets, mode)
    if fails:
        parts.append(gen_failw(plan, fails))
    parts.append(text)
    return "\n".join(parts), [nm]


# Tcl.

TCL_LIMITS = r"""# ---- proof time limits: commands not used by the AutoTrans scripts, each inside catch
if {[info exists ::env(AER_PROP_LIMIT)]} { set aer_prop_limit $::env(AER_PROP_LIMIT) } else { set aer_prop_limit 600s }
if {[info exists ::env(AER_SESSION_LIMIT)]} { set aer_session_limit $::env(AER_SESSION_LIMIT) } else { set aer_session_limit 8h }
if {[catch {set_prove_per_property_time_limit $aer_prop_limit} aer_msg]} { puts "AER WARNING: set_prove_per_property_time_limit failed: $aer_msg" } else { puts "AER: per-property time limit $aer_prop_limit" }
if {[catch {set_prove_time_limit $aer_session_limit} aer_msg]} { puts "AER WARNING: set_prove_time_limit failed: $aer_msg" } else { puts "AER: session time limit $aer_session_limit" }
"""


def tcl_traces(top, labels, trace_dir):
    """Tcl that tries to save counterexample traces as VCD.

    The 'visualize' syntax is not used by the AutoTrans scripts, so
    failures are logged and do not stop the run."""
    if not labels:
        return ""
    lst = " ".join(labels)
    return (
        "# ---- counterexample traces: UNVERIFIED 'visualize' syntax; failures are logged, not fatal.\n"
        "# Set AER_TRACES=0 to skip.\n"
        "if {![info exists ::env(AER_TRACES)] || $::env(AER_TRACES) != \"0\"} {\n"
        f"  file mkdir \"$::AQS_ROOT/{trace_dir}\"\n"
        "  set aer_ntr 0\n"
        f"  foreach aer_p {{{lst}}} {{\n"
        f"    if {{[catch {{visualize -violation -property {top}.$aer_p}} aer_msg]}} {{ continue }}\n"
        f"    if {{[catch {{visualize -save -vcd \"$::AQS_ROOT/{trace_dir}/$aer_p.vcd\" -force}} aer_msg]}} {{\n"
        "      puts \"AER TRACE WARNING $aer_p: $aer_msg\"\n"
        "    } else { incr aer_ntr }\n"
        "  }\n"
        "  puts \"AER: saved $aer_ntr trace(s)\"\n"
        "}\n")


def report_path(m, run):
    return f"{RAW}/{m}/{run}_results.txt"


def trace_dir(m):
    return f"{RAW}/{m}/traces"


def _files_for(plan, sv_files):
    return list(plan.rtl_files) + list(sv_files)


def gen_session_tcl(plan, run, sv_files, top, targets, traces=True, header_note=""):
    pre = tclgen.preamble(plan.module, files=_files_for(plan, sv_files), top=top)
    tr = tcl_traces(top, [t.label for t in targets if t.kind == "aer"], trace_dir(plan.module)) if traces else ""
    return ("# GENERATED by metrics/aer/gen_aer.py. Run from the repo root:\n"
            f"#   bash jasper/run_jg.sh {STAGE} {plan.module} {run} {BUILD}/{plan.module}/{run}.tcl\n"
            + header_note + pre + TCL_LIMITS
            + tclgen.prove_and_report(report_path(plan.module, run)) + tr + "exit\n")


def gen_am_tcl(plan, run, sv_files, tops_by_a):
    parts = ["# GENERATED by metrics/aer/gen_aer.py ('am' cross-check: one elaboration per assertion).\n"
             f"#   bash jasper/run_jg.sh {STAGE} {plan.module} {run} {BUILD}/{plan.module}/{run}.tcl\n"]
    for a, top in tops_by_a.items():
        parts.append(f"\n# ---- {a}\n")
        parts.append(tclgen.preamble(plan.module, files=_files_for(plan, sv_files), top=top))
        parts.append(TCL_LIMITS)
        parts.append(tclgen.prove_and_report(report_path(plan.module, f"{plan.module}_am{plan.suffix}__{a}")))
    parts.append("exit\n")
    return "".join(parts)


# Writers.

TARGET_COLUMNS = ["label", "kind", "module", "assertion", "signal", "level", "stands_for", "n",
                  "report", "jg_top"]


def targets_csv(plan, targets, report, top):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=TARGET_COLUMNS, lineterminator="\n")
    w.writeheader()
    for t in targets:
        w.writerow({"label": t.label, "kind": t.kind, "module": plan.module, "assertion": t.assertion,
                    "signal": t.signal, "level": t.level or "", "stands_for": ";".join(map(str, t.stands_for)),
                    "n": "" if t.n < 0 else t.n, "report": report, "jg_top": top})
    return buf.getvalue()


def signals_csv(plan, counts=None):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["module", "signal", "direction", "type", "unpacked", "in_O_M", "tamper_point",
                "live_internal_read_lines", "copy_write_lines", "used_by", "check"])
    for s in plan.sigs.values():
        c = (counts or {}).get(s.name, {})
        w.writerow([plan.module, s.name, s.direction, s.type_text, s.unpacked, int(s.in_om), s.tamper_point,
                    ";".join(map(str, s.reads_live)), ";".join(map(str, c.get("write_lines", []))),
                    ";".join(s.used_by), c.get("check", "")])
    return buf.getvalue()


def write_phase_aer(m, om_variant=DEFAULT_OM_VARIANT):
    plan = build_plan(m, om_variant)
    x = plan.suffix
    d = f"{BUILD}/{m}"
    files = []
    counts = {}
    if plan.needs_dut_copy:
        txt, counts = gen_dut_copy(plan)
        paths.write_text(f"{d}/aer_{m}_dut.sv", txt)
        files.append(f"{d}/aer_{m}_dut.sv")
    tg = targets_aer(plan)
    sv, tops = gen_sv_file(plan, tg, "history")
    paths.write_text(f"{d}/aer_{m}_miter{x}.sv", sv)
    files.append(f"{d}/aer_{m}_miter{x}.sv")
    run = f"{m}_aer{x}"
    paths.write_text(f"{d}/{run}.tcl", gen_session_tcl(plan, run, files, tops[0], tg,
                                                       header_note=f"# O_M variant: {OM_VARIANT_NOTE[plan.om_variant]}\n"))
    paths.write_text(f"{d}/{run}_targets.csv", targets_csv(plan, tg, report_path(m, run), tops[0]))
    paths.write_text(f"{d}/{m}_signals.csv", signals_csv(plan, counts))
    return plan, tg


def c2_pairs_from_report(plan, report_file):
    """(A, s) pairs that need C2 targets, from a phase-A report.

    A pair needs C2 when s can change O_M (base L5 not proven) and A does not resist
    at L5 (aer L5 not proven).  If aer L5 is proven the latency is 0 and no run is needed."""
    rows = parse_report_file(paths.rpath(*report_file.split("/")))
    st = {}
    for r in rows:
        if r.role != "assertion":
            continue
        meta = parse_label(r.name)
        if meta:
            st[r.name.split(".")[-1]] = r.status
    if st.get(lab_sanity_eq()) != "proven":
        return None, f"aer_sanity_eq is {st.get(lab_sanity_eq(), 'missing')}: miter invalid, C2 skipped"
    pairs = {}
    for a in plan.assertions:
        if st.get(lab_nofail(a.name)) != "proven":
            continue
        for s in plan.tested[a.name]:
            if st.get(lab_base(s, 5)) == "proven":
                continue
            if st.get(lab_aer(a.name, s, 5)) == "proven":
                continue
            pairs[(a.name, s)] = DLAT_N
    return pairs, ""


def _remove_stale_c2(m, x=""):
    for f in (f"{BUILD}/{m}/{m}_c2{x}.tcl", f"{BUILD}/{m}/aer_{m}_c2_miter{x}.sv", f"{BUILD}/{m}/{m}_c2{x}_targets.csv"):
        p = paths.rpath(*f.split("/"))
        if os.path.exists(p):
            os.remove(p)


def write_phase_c2(m, om_variant=DEFAULT_OM_VARIANT):
    res, msg = _write_phase_c2(m, om_variant)
    if res is None:
        _remove_stale_c2(m, "" if om_variant == DEFAULT_OM_VARIANT else f"_{om_variant}")
    return res, msg


def _write_phase_c2(m, om_variant=DEFAULT_OM_VARIANT):
    plan = build_plan(m, om_variant)
    x = plan.suffix
    if plan.combinational:
        return None, "pmp is combinational: C2 latency is 0 (AER L5 proven) or unbounded; no run"
    rep = report_path(m, f"{m}_aer{x}")
    if not os.path.exists(paths.rpath(*rep.split("/"))):
        return None, f"missing phase-A report {rep}"
    pairs, msg = c2_pairs_from_report(plan, rep)
    if pairs is None:
        return None, msg
    if not pairs:
        return None, "no (assertion, signal) pair needs C2 (all resist at L5 or have no O_M effect)"
    d = f"{BUILD}/{m}"
    files = []
    if plan.needs_dut_copy:
        txt, _ = gen_dut_copy(plan)
        paths.write_text(f"{d}/aer_{m}_dut.sv", txt)
        files.append(f"{d}/aer_{m}_dut.sv")
    tg = [Target(lab_sanity_eq(), "sanity_eq")]
    for a in plan.assertions:
        if any(k[0] == a.name for k in pairs):
            tg.append(Target(lab_nofail(a.name), "sanity_nofail", a.name))
    for (a, s), ns in pairs.items():
        for n in ns:
            tg.append(Target(lab_dlat(a, s, n), "dlat", a, s, 5, n, (5,)))
    sv, tops = gen_sv_file(plan, tg, "c2")
    paths.write_text(f"{d}/aer_{m}_c2_miter{x}.sv", sv)
    files.append(f"{d}/aer_{m}_c2_miter{x}.sv")
    run = f"{m}_c2{x}"
    paths.write_text(f"{d}/{run}.tcl", gen_session_tcl(plan, run, files, tops[0], tg, traces=False))
    paths.write_text(f"{d}/{run}_targets.csv", targets_csv(plan, tg, report_path(m, run), tops[0]))
    return (plan, tg), f"{len(pairs)} pair(s), {len(tg)} target(s)"


def write_phase_am(m, om_variant=DEFAULT_OM_VARIANT):
    plan = build_plan(m, om_variant)
    x = plan.suffix
    d = f"{BUILD}/{m}"
    files = []
    if plan.needs_dut_copy:
        txt, _ = gen_dut_copy(plan)
        paths.write_text(f"{d}/aer_{m}_dut.sv", txt)
        files.append(f"{d}/aer_{m}_dut.sv")
    names = [a.name for a in plan.assertions]
    tgs = {a: targets_am(plan, a) for a in names}
    sv, tops = gen_sv_file(plan, tgs, "am", names)
    paths.write_text(f"{d}/aer_{m}_am{x}.sv", sv)
    files.append(f"{d}/aer_{m}_am{x}.sv")
    run = f"{m}_am{x}"
    paths.write_text(f"{d}/{run}.tcl", gen_am_tcl(plan, run, files, dict(zip(names, tops))))
    allt = []
    buf = io.StringIO()
    for a, top in zip(names, tops):
        rep = report_path(m, f"{m}_am{x}__{a}")
        txt = targets_csv(plan, tgs[a], rep, top)
        buf.write(txt if not allt else txt.split("\n", 1)[1])
        allt += tgs[a]
    paths.write_text(f"{d}/{run}_targets.csv", buf.getvalue())
    return plan, allt


# Smoke test; its files are committed under jasper/aer/.

SMOKE_MODULE = "do"
SMOKE_ASSERTION = "do_SEC_1"
SMOKE_SIGNAL = "debug_csr_save_o"
SMOKE_LEVELS = (1, 5)
SMOKE_DLAT = (0, 1, 2)
UNVERIFIED_TCL = ["set_prove_time_limit", "set_prove_per_property_time_limit", "visualize"]
BEC_TCL = ["clear", "analyze", "elaborate", "clock", "reset", "prove", "report"]


def _smoke_plan(om_variant):
    plan = build_plan(SMOKE_MODULE, om_variant)
    # one assertion and one signal keep the smoke miter small
    plan.sigs = {SMOKE_SIGNAL: plan.sigs[SMOKE_SIGNAL]}
    plan.sigs[SMOKE_SIGNAL].used_by = [SMOKE_ASSERTION]
    plan.tested = {a: [s for s in v if s == SMOKE_SIGNAL] for a, v in plan.tested.items()}
    return plan


def smoke_texts():
    """{path: text} of the committed smoke-test files (deterministic).

    Section 2 runs the default comparison (O_M minus the tampered signal).
    Sections 3 and 4 use the strict variant (s kept in O_M), which has the
    hand-checked counterexamples, the assume-mode cross-check and the C2 targets.
    """
    plan = _smoke_plan(DEFAULT_OM_VARIANT)
    plan_s = _smoke_plan("strict")
    out = {}
    files = []
    dut, _ = gen_dut_copy(plan)
    out[f"{SMOKE_DIR}/aer_smoke_dut.sv"] = dut
    files.append(f"{SMOKE_DIR}/aer_smoke_dut.sv")
    tg = targets_aer(plan, assertions=[SMOKE_ASSERTION], signals=[SMOKE_SIGNAL], levels=SMOKE_LEVELS)
    sv, tops = gen_sv_file(plan, tg, "smoke")
    out[f"{SMOKE_DIR}/aer_smoke_miter.sv"] = sv
    tg_s = targets_aer(plan_s, assertions=[SMOKE_ASSERTION], signals=[SMOKE_SIGNAL], levels=SMOKE_LEVELS,
                       dlat={(SMOKE_ASSERTION, SMOKE_SIGNAL): SMOKE_DLAT})
    sv_s, tops_s = gen_sv_file(plan_s, tg_s, "smoke")
    out[f"{SMOKE_DIR}/aer_smoke_strict_miter.sv"] = sv_s
    am_tg = {SMOKE_ASSERTION: targets_am(plan_s, SMOKE_ASSERTION, [SMOKE_SIGNAL], SMOKE_LEVELS)}
    am_sv, am_tops = gen_sv_file(plan_s, am_tg, "am", [SMOKE_ASSERTION])
    out[f"{SMOKE_DIR}/aer_smoke_am.sv"] = am_sv
    raw = f"{RAW}/smoke"
    helps = BEC_TCL + UNVERIFIED_TCL
    tcl = ["# AER smoke test (module do, assertion do_SEC_1, test signal debug_csr_save_o).",
           "# GENERATED by metrics/aer/gen_aer.py --smoke (committed). Run from the repo root:",
           f"#   bash jasper/run_jg.sh {STAGE} smoke smoke_aer {SMOKE_TCL}",
           "# 1. help text of every JasperGold command the AER scripts use (BEC ones and UNVERIFIED ones)",
           "foreach c {" + " ".join(helps) + "} {",
           "  puts \"==== help $c\"",
           "  if {[catch {help $c} msg]} { puts \"help $c failed: $msg\" } else { puts $msg }",
           "}",
           "puts \"==== info commands *time_limit*: [info commands *time_limit*]\"",
           "puts \"==== info commands visualize*: [info commands visualize*]\"",
           "# 2. history-mode miter, DEFAULT comparison (O_M minus the tampered signal).",
           "#    debug_csr_save_o has no reader inside ibex_controller, so it can change no other O_M port:",
           "#    every base/aer target is expected proven (the pair is 'no O_M effect').",
           tclgen.preamble(SMOKE_MODULE, files=list(plan.rtl_files) + files + [f"{SMOKE_DIR}/aer_smoke_miter.sv"],
                           top=tops[0]).rstrip("\n"),
           "puts \"AQS_ROOT = $::AQS_ROOT\"",
           TCL_LIMITS.rstrip("\n"),
           tclgen.prove_and_report(f"{raw}/smoke_aer_results.txt").strip("\n"),
           "# 3. literal-assume cross-check ('am' mode, strict comparison) in the same session",
           tclgen.preamble(SMOKE_MODULE, files=list(plan.rtl_files) + files + [f"{SMOKE_DIR}/aer_smoke_am.sv"],
                           top=am_tops[0]).rstrip("\n"),
           TCL_LIMITS.rstrip("\n"),
           tclgen.prove_and_report(f"{raw}/smoke_aer_am_results.txt").strip("\n"),
           "# 4. history-mode miter, STRICT ablation (s kept in O_M): the hand-checkable counterexamples",
           tclgen.preamble(SMOKE_MODULE, files=list(plan.rtl_files) + files + [f"{SMOKE_DIR}/aer_smoke_strict_miter.sv"],
                           top=tops_s[0]).rstrip("\n"),
           TCL_LIMITS.rstrip("\n"),
           tclgen.prove_and_report(f"{raw}/smoke_aer_strict_results.txt").strip("\n"),
           tcl_traces(tops_s[0], [t.label for t in tg_s if t.kind == "aer"], f"{raw}/traces").rstrip("\n"),
           "exit", ""]
    out[SMOKE_TCL] = "\n".join(tcl)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["label", "expected_status", "why"])
    for t in tg:
        w.writerow([t.label] + list(SMOKE_EXPECTED_EXCL[t.kind]))
    for t in am_tg[SMOKE_ASSERTION]:
        w.writerow([f"am:{t.label}"] + list(SMOKE_EXPECTED[t.kind]))
    for t in tg_s:
        key = t.kind if t.kind != "dlat" else ("dlat0" if t.n == 0 else "dlat")
        w.writerow([f"strict:{t.label}"] + list(SMOKE_EXPECTED[key]))
    out[f"{SMOKE_DIR}/expected.csv"] = buf.getvalue()
    return out


# strict comparison (s kept in O_M): expectations checked by hand
SMOKE_EXPECTED = {
    "sanity_eq": ("proven", "identical copies with identical inputs never differ"),
    "sanity_nofail": ("proven", "do_SEC_1 holds on the clean design (BEC proof) and fv = 0 leaves u_dut clean"),
    "base": ("cex", "debug_csr_save_o is in O_M, so any nonzero test signal changes O_M at once"),
    "aer": ("cex", "flip debug_csr_save_o 1->0 in a debug-entry cycle: O_M differs, the antecedent of "
                   "do_SEC_1 is false, so it stays silent"),
    "dlat0": ("cex", "same question as the aer L5 target (cex)"),
    "dlat": ("cex", "the flip changes no state inside u_dut, so do_SEC_1 never fails later"),
}
# default comparison (O_M minus the tampered signal)
SMOKE_EXPECTED_EXCL = {
    "sanity_eq": SMOKE_EXPECTED["sanity_eq"],
    "sanity_nofail": SMOKE_EXPECTED["sanity_nofail"],
    "base": ("proven", "debug_csr_save_o is removed from the comparison and has no reader inside "
                       "ibex_controller (do_signals.csv: no live internal read), so no other O_M port can change"),
    "aer": ("proven", "implied by the base target (stronger antecedent, same consequent): no O_M effect"),
}


def write_smoke():
    for p, txt in smoke_texts().items():
        paths.write_text(p, txt)
    return sorted(smoke_texts())


# Command line.

def summary(mods):
    rows = []
    for m in mods:
        plan = build_plan(m)
        tg = targets_aer(plan)
        k = {}
        for t in tg:
            k[t.kind] = k.get(t.kind, 0) + 1
        rows.append((m, len(plan.assertions), len(plan.sigs), k, plan.needs_dut_copy))
    return rows


def om_variant_from_argv(argv):
    """O_M variant from --strict-om or --om-variant excl|strict; default 'excl'."""
    if "--om-variant" in argv:
        v = argv[argv.index("--om-variant") + 1]
    elif "--strict-om" in argv:
        v = "strict"
    else:
        v = DEFAULT_OM_VARIANT
    if v not in OM_VARIANTS:
        raise SystemExit(f"--om-variant must be one of {OM_VARIANTS}")
    return v


def _mods(argv):
    if "--modules" in argv:
        return argv[argv.index("--modules") + 1].split(",")
    return paths.module_keys()


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--smoke-check" in argv:
        bad = []
        for p, txt in smoke_texts().items():
            fp = paths.rpath(*p.split("/"))
            cur = paths.read_text(p) if os.path.exists(fp) else None
            if cur != txt:
                bad.append(p)
        for p in bad:
            print(f"STALE: {p} differs from the generator output; run: python3 -m metrics.aer.gen_aer --smoke")
        if not bad:
            print("smoke files are up to date")
        return 1 if bad else 0
    if "--smoke" in argv:
        for p in write_smoke():
            print("wrote", p)
        return 0
    if "--summary" in argv:
        tot = 0
        for m, na, ns, k, dc in summary(_mods(argv)):
            n = sum(k.values())
            tot += n
            print(f"{m:4} assertions={na:2} tampered_signals={ns:2} dut_copy={int(dc)} targets={n:4} {k}")
        print(f"total phase-A targets: {tot}")
        return 0
    phase = argv[argv.index("--phase") + 1] if "--phase" in argv else "aer"
    omv = om_variant_from_argv(argv)
    x = "" if omv == DEFAULT_OM_VARIANT else f"_{omv}"
    print(f"O_M variant {omv}: {OM_VARIANT_NOTE[omv]}")
    rc = 0
    for m in _mods(argv):
        try:
            if phase == "aer":
                plan, tg = write_phase_aer(m, omv)
                print(f"{m}: phase A, {len(tg)} targets -> {BUILD}/{m}/{m}_aer{x}.tcl")
            elif phase == "c2":
                res, msg = write_phase_c2(m, omv)
                print(f"{m}: C2: {msg}" + (f" -> {BUILD}/{m}/{m}_c2{x}.tcl" if res else ""))
            elif phase == "am":
                plan, tg = write_phase_am(m, omv)
                print(f"{m}: am cross-check, {len(plan.assertions)} elaborations, {len(tg)} targets -> "
                      f"{BUILD}/{m}/{m}_am{x}.tcl")
            else:
                print(f"unknown phase {phase}")
                return 2
        except GenError as ex:
            print(f"{m}: ERROR: {ex}")
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
