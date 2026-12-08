"""SAPC-out target set: NS31A security signals S_M  U  all output ports O_M.

add_output_targets(mm) adds every output port of the JasperGold top to a SAPC module model as an
extra target (kind 'driven', scope 'port_output').  Everything else (Q1 pairs, cut sessions,
checker bindings) is the unchanged SAPC machinery.  Clock/reset are inputs, so they never appear.
For PMP the outputs are those of the DUT ibex_pmp, addressed as u_dut.<port>.

The analysis (metrics.aqrs_out.analyze) calls add_output_targets explicitly.  The TCL generator
(metrics.aqrs_out.gen) instead calls apply(), which rebinds metrics.sapc.model.build_model and the
model's STAGE / BUILD_DIR / RAW_DIR globals for the whole process, because the shared SAPC
generator (metrics.sapc.gen_sapc) reads those globals; the same pattern is used by
metrics.aqrs_refined.gen and metrics.aqrs_gapclose.gen.  It is kept as written since it only
affects the generation of the shipped JasperGold scripts.
"""
from metrics.common import paths
from metrics.common.rtl_model import Design
from metrics.sapc import model

STAGE = "aqrs_out_sapc"
OUT = "jasper/aqrs_out"
MODS = ["cf", "do", "eti", "mt", "csr", "ma", "ie", "ie_ex", "ru", "pmp"]
TOP_OF = {"cf": "ibex_controller", "do": "ibex_controller", "eti": "ibex_controller", "mt": "ibex_controller",
          "csr": "ibex_cs_registers", "ma": "ibex_load_store_unit", "ie": "ibex_id_stage",
          "ie_ex": "ibex_ex_block", "ru": "ibex_wb_stage", "pmp": "ibex_pmp"}

_cache = {}


def output_ports(m):
    """[(jg_path, port_name)] of the outputs of module m, in declaration order."""
    if m in _cache:
        return _cache[m]
    e = paths.load_modules()[m]
    files = [f for f in e["analyze_order"]
             if f.startswith("rtl/") or (e["combinational"] and f == e["bind_file"])]
    d = Design(files)
    if e["combinational"]:
        top, pre = d.modules["ibex_pmp"], "u_dut."
    else:
        top, pre = d.modules[e["top"]], ""
    outs = [(pre + n, n) for n, p in top.ports.items() if p.direction == "output"]
    _cache[m] = outs
    return outs


def add_output_targets(mm):
    """Append the output ports of module mm.module that are not yet SAPC targets; returns mm."""
    have = {s.jg for s in mm.signals}
    for jg, name in output_ports(mm.module):
        if jg not in have:
            mm.signals.append(model.SecSignal(jg, name, "port_output", "driven", "", None))
    return mm


def apply(stage=STAGE, out=OUT):
    """Generator only: make every model built in this process carry the output targets."""
    orig = model.build_model

    def build(m, *a, **kw):
        return add_output_targets(orig(m, *a, **kw))
    model.build_model = build
    model.STAGE, model.BUILD_DIR, model.RAW_DIR = stage, out + "/sapc", f"results/raw/{stage}"
