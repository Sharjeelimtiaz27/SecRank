"""The SAPC model of one logical module: inputs, security signals, assertions.

No JasperGold here.  For module M:
  I_M  primary inputs of the JasperGold top: its input ports, or for PMP the
       undriven free variables of the wrapper ibex_pmp_fpv.  Clock and reset
       are left out (reset is held by ``reset -expression``, the clock is
       declared with ``clock``).
  S_M  security signals from config/security_signals.json, by their
       JasperGold path relative to the top (``jg_path``).
  A_M  assertions of M with their explicit failure wires
       (results/inventory/checker_conversion.csv, column fail_wire).

Signal kinds:
  input   s is itself in I_M.  An input has no driver, so its only pair is
          (s, s), which is in P_M by definition.  A deviation is modelled by
          cutting the checkers' copies of s (u_<m>_assert.s, u_<m>_fail.s):
          the design keeps the real input while the assertion sees another value.
  driven  every other s (output port, internal net, PMP u_dut.* port).
          A deviation is modelled by cutting the net s itself.
  excluded clock / reset, stored with the reason.

Queries (clean RTL + build/checkers/<m>_fail_wires.sv; decision rule in classify.py):
  Q1(i, s)   SPV, base design             path i -> s ?            defines P_M
  W(s, A)    design D_s with s cut         FPV of A  (cex = path)   and
                                           SPV s -> fail_A          (cross-check)
"""
import csv
import json
from dataclasses import dataclass, field

from metrics.common import paths
from metrics.common.assertions import load_all, load_checker_files
from metrics.common.rtl_model import Design

STAGE = "aqrs_sapc"
BUILD_DIR = "build/sapc"
RAW_DIR = f"results/raw/{STAGE}"
OUT_DIR = "results/aqrs"
FAIL_DIR = "build/checkers"
CONVERSION_CSV = "results/inventory/checker_conversion.csv"
EQUIV_CSV = "results/inventory/checker_equivalence.csv"


@dataclass
class SecSignal:
    jg: str            # path relative to the top, e.g. 'illegal_csr_insn_o' or 'u_dut.debug_mode_i'
    name: str          # name in the scope module
    scope: str         # port_input | port_output | internal (from security_signals.json)
    kind: str          # input | driven | excluded
    reason: str = ""   # for excluded signals
    width: object = None


@dataclass
class AssertionRef:
    name: str
    fail_wire: str     # relative to the top, '' if not convertible
    form: str
    convertible: bool


@dataclass
class ModuleModel:
    module: str
    top: str
    combinational: bool
    clock: str
    reset_signal: str
    inputs: list                      # I_M (names relative to the top)
    excluded_inputs: list             # [(name, reason)]
    signals: list                     # [SecSignal] (all of S_M, including excluded)
    assertions: list                  # [AssertionRef] in inventory order
    fail_file: str                    # build/checkers/<m>_fail_wires.sv
    checker_instance: str = ""        # instance of the original checker (u_csr_assert); '' for PMP
    checker_ports: tuple = ()         # port names of the original checker module
    inventory: dict = field(default_factory=dict)   # assertion name -> metrics.common Assertion
    notes: list = field(default_factory=list)

    @property
    def driven(self):
        return [s for s in self.signals if s.kind == "driven"]

    @property
    def input_signals(self):
        return [s for s in self.signals if s.kind == "input"]

    @property
    def usable_assertions(self):
        return [a for a in self.assertions if a.convertible and a.fail_wire]


def reset_signal_of(entry):
    """'!rst_ni' -> 'rst_ni' ('' for combinational modules)."""
    r = (entry.get("reset") or "").replace(" ", "")
    return r[1:] if r.startswith("!") else r


def primary_inputs(m, entry):
    """(inputs, excluded) of the JasperGold top of module m."""
    files = [f for f in entry["analyze_order"]
             if f.startswith("rtl/") or (entry["combinational"] and f == entry["bind_file"])]
    d = Design(files)
    top = d.modules[entry["top"]]
    clk = entry.get("clock") or ""
    rst = reset_signal_of(entry)
    excluded = []
    if entry["combinational"]:
        # the PMP wrapper has no ports; its free inputs are the undriven variables
        ins = []
        for n in sorted(top.decls, key=lambda x: top.decls[x]):
            if d.direct_sites(entry["top"], n):
                continue          # driven inside the wrapper (pmp_req_err_o by u_dut)
            ins.append(n)
        return ins, excluded
    ins = []
    for name, p in top.ports.items():
        if p.direction != "input":
            continue
        if name == clk:
            excluded.append((name, "clock (declared with 'clock'); not a data source"))
        elif name == rst:
            excluded.append((name, "reset input (held inactive after 'reset -expression'); not a data source"))
        else:
            ins.append(name)
    return ins, excluded


def load_conversion():
    out = {}
    with open(paths.rpath(*CONVERSION_CSV.split("/")), encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            out[(r["module"], r["name"])] = r
    return out


def load_security_signals():
    return json.loads(paths.read_text("config/security_signals.json"))["modules"]


def build_model(m, entry=None, sec=None, conv=None, inventory=None, checker=None):
    entry = entry or paths.load_modules()[m]
    checker = checker if checker is not None else load_checker_files()[m]
    sec = sec if sec is not None else load_security_signals()[m]
    conv = conv if conv is not None else load_conversion()
    inventory = inventory if inventory is not None else [a for a in load_all() if a.module == m]
    ins, excl_in = primary_inputs(m, entry)
    clk = entry.get("clock") or ""
    rst = reset_signal_of(entry)
    inset = set(ins)
    sigs = []
    for s in sec["signals"]:
        jg = s["jg_path"]
        if s["name"] in (clk, rst) and not entry["combinational"]:
            sigs.append(SecSignal(jg, s["name"], s["scope"], "excluded",
                                  "clock/reset input: excluded from P_M (not a data source)", s.get("width")))
        elif jg in inset:
            sigs.append(SecSignal(jg, s["name"], s["scope"], "input", "", s.get("width")))
        else:
            sigs.append(SecSignal(jg, s["name"], s["scope"], "driven", "", s.get("width")))
    asrt = []
    for a in inventory:
        c = conv.get((m, a.name), {})
        ok = c.get("convertible") == "1" and bool(c.get("fail_wire"))
        asrt.append(AssertionRef(a.name, c.get("fail_wire", "") if ok else "", c.get("form", ""), ok))
    notes = []
    if any(not a.convertible for a in asrt):
        notes.append("some assertions have no fail wire (not convertible); they get no SAPC value")
    return ModuleModel(m, entry["top"], bool(entry["combinational"]), clk, rst, ins, excl_in, sigs,
                       asrt, f"{FAIL_DIR}/{m}_fail_wires.sv", checker.instance,
                       tuple(p.name for p in checker.ports), {a.name: a for a in inventory}, notes)


def build_all(modules=None):
    mods = paths.load_modules()
    sec = load_security_signals()
    conv = load_conversion()
    cfs = load_checker_files()
    out = {}
    for m in sorted(mods):
        if modules and m not in modules:
            continue
        out[m] = build_model(m, mods[m], sec[m], conv, list(cfs[m].assertions), cfs[m])
    return out


# Query sets.

def q1_pairs(mm):
    """Q1(i, s): every primary input against every driven security signal."""
    return [(i, s.jg) for s in mm.driven for i in mm.inputs]


def cut_signals(mm):
    """Signals that get a cut session D_s (kinds driven and input), in S_M order."""
    return [s for s in mm.signals if s.kind in ("driven", "input")]


def cut_nets(mm, s, checker_ports, checker_instance):
    """Nets to stopat for a deviation of s, relative to the top.

    Driven s: the net itself.  Input s: its copies inside the bound checker
    instances (original assertions and fail wires), or [] if s is not a
    checker port, in which case no assertion can see the deviation
    (no reader, so the cut cannot change any assertion)."""
    if s.kind == "driven":
        return [s.jg]
    if s.kind == "input":
        if s.name not in checker_ports or not checker_instance:
            return []
        return [f"{checker_instance}.{s.name}", f"u_{mm.module}_fail.{s.name}"]
    return []


def main():
    for m, mm in build_all().items():
        print(f"{m:4} top={mm.top:22} |I|={len(mm.inputs):3} |S|={len(mm.signals):3} "
              f"driven={len(mm.driven):3} input={len(mm.input_signals):3} "
              f"excluded={sum(1 for s in mm.signals if s.kind == 'excluded')} "
              f"|A|={len(mm.assertions):3} Q1={len(q1_pairs(mm)):4} cut sessions={len(cut_signals(mm)):3}")


if __name__ == "__main__":
    main()
