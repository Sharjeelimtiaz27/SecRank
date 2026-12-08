"""Build the JasperGold Tcl preamble for one logical module.

Uses only commands that appear in the AutoTrans JasperGold scripts (inputs/bec/tcl):
``clear -all``, ``analyze -sv12 +incdir+...``, ``elaborate -top ... [-bbox_m X]``,
``clock clk_i`` / ``clock -none``, ``reset -expression {!rst_ni}`` / ``reset -none``,
``prove -all``, ``report -results -force -file``. ``source`` is plain Tcl.

The analyze order, top and clock/reset come from config/modules.json; the
elaborate options (``-bbox_m`` for ma) and the exact clock/reset lines are
read from the AutoTrans script of the module, because modules.json does not store
them. A module without such a script (``ie_ex``, the hand translation of NS31A
IE group 3) gets no elaborate options and the same
clock/reset style as the other modules, built from modules.json:
``clock <clock>`` + ``reset -expression {<reset>}`` (sequential) or
``clock -none`` + ``reset -none`` (combinational).

Path modes:
  'paths_tcl' (default)  ``source jasper/common/paths.tcl`` then "$::AQS_ROOT/<file>"
  'relative'             paths relative to the repo root (JG started from the root)
  'absolute'             paths under an explicit ``root``

Trojans: every Trojan file renames its module (e.g. ``ibex_controller_trojan_Leak``),
so a Trojan run needs (a) the RTL file replaced, (b) the top renamed when the
Trojan module is the top, and (c) a copy of the bind file whose ``bind <target>``
names the Trojan module (PMP: a copy of the wrapper that instantiates the
Trojan module). ``trojan_variant`` works this out; ``write_trojan_variant_files``
writes the copies under build/.
"""
import os
import re

from . import paths
from .svtext import clean

PATHS_TCL = "jasper/common/paths.tcl"


def bec_tcl_path(m):
    return f"inputs/bec/tcl/{m}_jg.tcl"


def has_bec_script(m):
    """False for modules without an AutoTrans script (ie_ex)."""
    return os.path.exists(paths.rpath(*bec_tcl_path(m).split("/")))


def bec_tcl_text(m):
    return paths.read_text(bec_tcl_path(m))


def bec_elaborate_options(m):
    """Options after '-top <top>' in the BEC elaborate line ('' if none or no BEC script)."""
    if not has_bec_script(m):
        return ""
    line = re.search(r"^elaborate\s+-top\s+\S+(.*)$", bec_tcl_text(m), re.M)
    return line.group(1).strip() if line else ""


def default_clock_reset_lines(m):
    """Clock/reset lines built from modules.json, in the style of the BEC scripts."""
    e = paths.load_modules()[m]
    if e["combinational"] or not e.get("clock"):
        return ["clock -none", "reset -none"]
    return [f"clock {e['clock']}", "reset -expression {" + e["reset"] + "}"]


def bec_clock_reset_lines(m):
    """The exact clock and reset lines of the BEC script (modules.json default without one)."""
    if not has_bec_script(m):
        return default_clock_reset_lines(m)
    txt = bec_tcl_text(m)
    clk = re.search(r"^clock\b.*$", txt, re.M).group(0).rstrip()
    rst = re.search(r"^reset\b.*$", txt, re.M).group(0).rstrip()
    return [clk, rst]


def file_list(m, replace=None, drop=None, prepend=None, append=None):
    """Analyze order for module m with edits (all repo-relative paths).

    replace: {original_path: new_path}; every key must be in the order.
    drop:    paths to remove (must be in the order).
    prepend: files analyzed before the assertion/bind file (after the RTL).
    append:  files analyzed after everything else.
    """
    e = paths.load_modules()[m]
    order = list(e["analyze_order"])
    for old, new in (replace or {}).items():
        if old not in order:
            raise ValueError(f"{m}: cannot replace {old}: not in analyze order {order}")
        order[order.index(old)] = new
    for d in drop or []:
        if d not in order:
            raise ValueError(f"{m}: cannot drop {d}: not in analyze order")
        order.remove(d)
    if prepend:
        bind_now = (replace or {}).get(e["bind_file"], e["bind_file"])
        pos = order.index(bind_now) if bind_now in order else len(order)
        order[pos:pos] = list(prepend)
    order += list(append or [])
    return order


def _fmt_inc(inc, mode, root):
    if mode == "absolute":
        return f"+incdir+{root}/{inc}"
    if mode == "relative":
        return f"+incdir+{inc}"
    return f'"+incdir+$::AQS_ROOT/{inc}"'


def fmt_path(f, mode="paths_tcl", root=None):
    """A file path as it should appear in Tcl for the given mode."""
    if mode == "absolute":
        return "{" + f"{root}/{f}" + "}"
    if mode == "relative":
        return "{" + f + "}"
    if mode == "paths_tcl":
        return f'"$::AQS_ROOT/{f}"'
    raise ValueError(f"unknown path mode {mode}")


def preamble(m, path_mode="paths_tcl", root=None, replace=None, drop=None, prepend=None,
             append=None, top=None, elaborate_options=None, clock_reset=None, files=None):
    """clear / analyze / elaborate / clock / reset lines for module m.

    files: give a complete analyze list yourself (overrides replace/drop/...).
    """
    if path_mode == "absolute" and not root:
        raise ValueError("path_mode='absolute' needs root")
    e = paths.load_modules()[m]
    files = files if files is not None else file_list(m, replace, drop, prepend, append)
    incs = " ".join(_fmt_inc(i, path_mode, root) for i in e["incdirs"])
    lines = ["clear -all"]
    if path_mode == "paths_tcl":
        lines.append(f"source {PATHS_TCL}")
    lines.append("")
    for f in files:
        lines.append(f"analyze -sv12 {incs} {fmt_path(f, path_mode, root)}")
    lines.append("")
    opts = bec_elaborate_options(m) if elaborate_options is None else elaborate_options
    lines.append(f"elaborate -top {top or e['top']}" + (f" {opts}" if opts else ""))
    lines.extend(clock_reset or bec_clock_reset_lines(m))
    return "\n".join(lines) + "\n"


def report_results_line(out_file, path_mode="paths_tcl", root=None):
    return f"report -results -force -file {fmt_path(out_file, path_mode, root)}"


def prove_and_report(out_file, path_mode="paths_tcl", root=None):
    return "\nprove -all\n\n" + report_results_line(out_file, path_mode, root) + "\n"


# Trojan runs.

TROJAN_CATEGORIES = ["Availability", "Covert", "DoS", "Integrity", "Leak", "Privilege"]


def module_name_in_file(rel_path):
    m = re.search(r"\bmodule\s+(\w+)", clean(paths.read_text(rel_path)))
    return m.group(1) if m else None


def trojan_info(trojan_path):
    """rtl_module, category and module name of a Trojan file."""
    base = os.path.basename(trojan_path)[:-3]
    rtl_module, cat = base.rsplit("_trojan_", 1)
    return {"trojan": paths.posix(trojan_path), "id": base, "rtl_module": rtl_module,
            "category": cat, "trojan_module": module_name_in_file(trojan_path)}


def elaborated_modules(m, files=None):
    """Module names reachable from the top of m (instantiation closure)."""
    from .rtl_model import Design  # local import to keep tclgen light
    e = paths.load_modules()[m]
    d = Design([f for f in (files or e["analyze_order"]) if f.endswith(".sv")])
    return d.hierarchy(e["top"])


def trojan_variant(m, trojan_path):
    """How to run module m's assertions on one Trojan file.

    Returns a dict with: observable (bool), reason, top, replace (for
    file_list/preamble), retarget {'file','pattern','new','out_name'} or None.
    """
    e = paths.load_modules()[m]
    info = trojan_info(trojan_path)
    orig = f"rtl/ibex/original/{info['rtl_module']}.sv"
    v = dict(info)
    v.update({"logical_module": m, "original_file": orig, "top": e["top"],
              "replace": {}, "retarget": None, "observable": True, "reason": ""})
    if orig not in e["analyze_order"]:
        v.update(observable=False, reason=f"{orig} is not analyzed for module {m}")
        return v
    hier = elaborated_modules(m)
    if info["rtl_module"] not in hier:
        v.update(observable=False,
                 reason=(f"{info['rtl_module']} is analyzed but not instantiated under top "
                         f"{e['top']} (hierarchy: {', '.join(sorted(hier))}); the Trojan "
                         f"cannot affect any signal the bind file observes"))
        return v
    v["replace"][orig] = info["trojan"]
    tag = info["id"]
    if info["rtl_module"] == e["top"]:
        v["top"] = info["trojan_module"]
        v["retarget"] = {"file": e["bind_file"], "pattern": r"\bbind\s+" + re.escape(e["top"]) + r"\b",
                         "new": f"bind {info['trojan_module']}",
                         "out_name": f"{m}__{tag}__bind.sv"}
    else:
        # the Trojan module is instantiated below the top (PMP wrapper)
        v["retarget"] = {"file": e["bind_file"],
                         "pattern": r"\b" + re.escape(info["rtl_module"]) + r"(\s*#)",
                         "new": info["trojan_module"] + r"\1",
                         "out_name": f"{m}__{tag}__wrapper.sv"}
    return v


def retarget_copy(src_rel, pattern, new, dst_rel):
    """Copy src with exactly one regex substitution (raises otherwise)."""
    txt = paths.read_text(src_rel)
    out, n = re.subn(pattern, new, txt)
    if n != 1:
        raise ValueError(f"{src_rel}: expected exactly 1 match of {pattern!r}, found {n}")
    paths.write_text(dst_rel, out)
    return dst_rel


def write_trojan_variant_files(v, out_dir="build/tes_variants"):
    """Write the retargeted copy; return the full replace map for file_list()."""
    if not v["observable"]:
        raise ValueError(f"{v['id']} not observable for {v['logical_module']}: {v['reason']}")
    rep = dict(v["replace"])
    if v["retarget"]:
        r = v["retarget"]
        dst = f"{out_dir}/{r['out_name']}"
        retarget_copy(r["file"], r["pattern"], r["new"], dst)
        rep[r["file"]] = dst
    return rep
