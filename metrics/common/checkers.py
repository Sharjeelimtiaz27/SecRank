"""Generate explicit 1-bit failure wires fail_<name> for the assertions.

For every assertion of a supported form this writes, under build/checkers/:

  <m>_fail_wires.sv     a checker module with the same port list as the
                        original assertion module (PMP: the wrapper's free
                        signals as inputs), bound the same way as the original
                        (bind <target> <m>_fail_wires [#(...)] u_<m>_fail (.*);).
                        It defines  logic fail_<name>  (1 exactly in the cycle
                        in which the original assertion fails) and
                          eq_<name>:      assert property (@(posedge clk) fail_<name> == 1'b0);
                          cov_att_<name>: cover  property (@(posedge clk) <attempt condition>);
                        (PMP: immediate assert/cover in always_comb).
                        On any design, eq_<name> must get the same result as
                        the original assertion.
  <m>_equiv_harness.sv  design-independent check (sequential modules): for each
                        assertion A, two tops with every signal a free input:
                          eqs_<name>: assume A,              assert fail==0  (A holds => no fail)
                          eqc_<name>: assume fail==0,        assert A        (no fail => A holds)
                        If both are proven, fail_<name> fires exactly when A fails.
  <m>_equiv.tcl, <m>_harness.tcl, smoke_foundation.tcl   JasperGold scripts.

Supported forms (anything else is listed as unconvertible with the reason):
  S0  @(posedge clk) [disable iff (!rst_ni)]  B           B boolean
  S1  @(posedge clk) [disable iff (!rst_ni)]  A |-> C     A, C boolean
  S2  @(posedge clk) [disable iff (!rst_ni)]  A |=> C     or  A |-> ##1 C
  P   PMP immediate  assert (E)  inside always_comb       fail = !(E)
"Boolean" means no sequence or property operators. The sampled-value
functions $past(x) (one argument), $rose(x), $fell(x), $stable(x) and
$changed(x) are allowed; each becomes an explicit flop  sv_<name>_<k> <= x
without reset, because the SVA $past is not reset either.

Fail-wire semantics (cycle based, sampled values = values in that cycle):
  S0: fail = EN && !B
  S1: fail = EN && A && !C
  S2: att  <= EN && A   (flop, async reset by rst_ni)
      fail = EN && att && !C
  EN = rst_ni when 'disable iff (!rst_ni)', else 1'b1.

Run:  python3 -m metrics.common.checkers [--bind-target NAME --module M --out FILE]
"""
import csv
import io
import re
import sys

from . import paths, tclgen
from .assertions import load_checker_files
from .svtext import find_matching, norm_ws, split_top_level

OUT_DIR = "build/checkers"
RAW_STAGE = "foundation"

_BAD_WORDS = ["throughout", "within", "intersect", "until", "s_until", "until_with",
              "s_until_with", "eventually", "s_eventually", "nexttime", "s_nexttime",
              "always", "s_always", "first_match", "not", "and", "or", "implies", "iff",
              "if", "case", "accept_on", "reject_on", "sync_accept_on", "sync_reject_on"]
_SVF_RE = re.compile(r"\$(past|rose|fell|stable|changed)\s*\(")


class Unsupported(Exception):
    pass


def _check_boolean(expr, what):
    if "##" in expr:
        raise Unsupported(f"{what} contains a cycle delay ##")
    for op in ("|->", "|=>"):
        if op in expr:
            raise Unsupported(f"{what} contains a nested implication {op}")
    for pat in (r"\[\s*\*", r"\[\s*->", r"\[\s*="):
        if re.search(pat, expr):
            raise Unsupported(f"{what} contains a sequence repetition operator")
    for w in _BAD_WORDS:
        if re.search(r"(?<![\w$])" + w + r"(?!\w)", expr):
            raise Unsupported(f"{what} contains the sequence/property operator '{w}'")
    for sf in re.findall(r"\$(\w+)", expr):
        if sf not in ("past", "rose", "fell", "stable", "changed", "bits", "countones",
                      "onehot", "onehot0", "isunknown", "signed", "unsigned", "clog2"):
            raise Unsupported(f"{what} uses ${sf}")


def _rewrite_sampled(expr, tag, port_types, clk, regs):
    """Replace sampled-value calls by explicit flops; the new (decl, logic) pairs go to regs."""
    out, i = [], 0
    while True:
        m = _SVF_RE.search(expr, i)
        if not m:
            out.append(expr[i:])
            break
        out.append(expr[i:m.start()])
        po = m.end() - 1
        pc = find_matching(expr, po)
        if pc < 0:
            raise Unsupported("unbalanced parentheses in a sampled-value call")
        arg = expr[po + 1:pc].strip()
        if len(split_top_level(arg, ",")) != 1:
            raise Unsupported(f"${m.group(1)} with more than one argument")
        if _SVF_RE.search(arg):
            raise Unsupported("nested sampled-value functions")
        fn = m.group(1)
        k = sum(1 for r in regs if r[0].split()[-1].rstrip(";").startswith(f"sv_{tag}_")) + 1
        reg = f"sv_{tag}_{k}"
        bare = re.fullmatch(r"[A-Za-z_]\w*", arg)
        if fn in ("rose", "fell"):
            cur = f"svc_{tag}_{k}"
            regs.append((f"logic {reg};", f"always_ff @(posedge {clk}) {reg} <= {arg};"))
            regs.append((f"logic {cur};", f"assign {cur} = {arg};"))
            out.append(f"(!{reg} && {cur})" if fn == "rose" else f"({reg} && !{cur})")
        else:
            if bare and arg in port_types:
                typ = port_types[arg]
            else:
                typ = f"logic [$bits({arg})-1:0]"
            regs.append((f"{typ} {reg};", f"always_ff @(posedge {clk}) {reg} <= {arg};"))
            if fn == "past":
                out.append(reg)
            elif fn == "stable":
                out.append(f"({reg} == ({arg}))")
            else:
                out.append(f"({reg} != ({arg}))")
        i = pc + 1
    return "".join(out)


def convert(a, port_types):
    """Convert one assertion to a fail wire.

    Returns a dict with ok, form, reason, decls, logic, fail, eq, cov,
    attempt_expr and fail_expr (plus clock for sequential forms). An
    unsupported form gives ok=False and the reason.
    """
    res = {"name": a.name, "module": a.module, "ok": False, "form": "", "reason": "",
           "decls": [], "logic": [], "fail": f"fail_{a.name}", "eq": f"eq_{a.name}",
           "cov": f"cov_att_{a.name}", "attempt_expr": "", "fail_expr": ""}
    try:
        if a.kind == "immediate":
            res["form"] = "P"
            res["fail_expr"] = f"!({a.body})"
            res["attempt_expr"] = a.antecedent or "1'b1"
            res["decls"].append(f"logic {res['fail']};")
            res["logic"].append(f"assign {res['fail']} = {res['fail_expr']};")
            res["ok"] = True
            return res
        m = re.fullmatch(r"posedge\s+([A-Za-z_]\w*)", a.clock or "")
        if not m:
            raise Unsupported(f"clock '{a.clock}' is not 'posedge <signal>'")
        clk = m.group(1)
        dis = a.disable_iff.replace(" ", "")
        if dis == "":
            en, rst = "1'b1", None
        elif dis == "!rst_ni":
            en, rst = "rst_ni", "rst_ni"
        else:
            raise Unsupported(f"disable iff ({a.disable_iff}) is not '!rst_ni'")
        regs = []
        tag = a.name
        if a.implication == "none":
            _check_boolean(a.body, "property body")
            b = _rewrite_sampled(a.body, tag, port_types, clk, regs)
            res["form"] = "S0"
            fail_expr = f"{en} && !({b})"
            att_expr = en
        else:
            ante = a.antecedent
            cons = a.consequent
            delay = 0
            mdl = re.match(r"##\s*(\d+)\s*(.*)$", cons, re.S)
            if mdl:
                delay = int(mdl.group(1))
                cons = mdl.group(2).strip()
            if a.implication == "|=>":
                delay += 1
            if delay not in (0, 1):
                raise Unsupported(f"total consequent delay {delay} (only 0 or 1 supported)")
            _check_boolean(ante, "antecedent")
            _check_boolean(cons, "consequent")
            A = _rewrite_sampled(ante, tag, port_types, clk, regs)
            C = _rewrite_sampled(cons, tag, port_types, clk, regs)
            att_expr = f"{en} && ({A})"
            if delay == 0:
                res["form"] = "S1"
                fail_expr = f"{en} && ({A}) && !({C})"
            else:
                res["form"] = "S2"
                att = f"att_{tag}"
                regs.append((f"logic {att};",
                             (f"always_ff @(posedge {clk} or negedge {rst}) if (!{rst}) {att} <= 1'b0; "
                              f"else {att} <= ({A});") if rst else
                             f"always_ff @(posedge {clk}) {att} <= ({A});"))
                fail_expr = f"{en} && {att} && !({C})"
        res["decls"] = [r[0] for r in regs] + [f"logic {res['fail']};"]
        res["logic"] = [r[1] for r in regs] + [f"assign {res['fail']} = {fail_expr};"]
        res["fail_expr"] = fail_expr
        res["attempt_expr"] = att_expr
        res["clock"] = clk
        res["ok"] = True
    except Unsupported as ex:
        res["reason"] = str(ex)
    return res


def _port_types(cf):
    return {p.name: p.type_text for p in cf.ports}


def _rename_header(header_text, new_name):
    return re.sub(r"^module\s+\w+", f"module {new_name}", header_text, count=1)


def fail_module_name(m):
    return f"{m}_fail_wires"


def fail_instance(m):
    return f"u_{m}_fail"


def gen_in_design(cf, bind_target=None):
    """Text of build/checkers/<m>_fail_wires.sv and the conversion results."""
    m = cf.module
    convs = []
    lines = [f"// GENERATED by metrics/common/checkers.py -- do not edit.",
             f"// Explicit failure wires for the assertions of logical module '{m}'.",
             f"// Source: {cf.path} (unchanged). fail_<name> == 1 exactly when <name> fails.",
             ""]
    if cf.pmp_decls:
        lines += [f"module {fail_module_name(m)}",
                  "  import ibex_pkg::*;",
                  "#(",
                  "  parameter int unsigned PMPNumChan    = 2,",
                  "  parameter int unsigned PMPNumRegions = 4",
                  ") ("]
        plines = [f"  input {t} {n}" + (f" {u}" if u else "") for (t, n, u) in cf.pmp_decls]
        lines += [",\n".join(plines), ");", ""]
        body_assert, body_cover = [], []
        for a in cf.assertions:
            c = convert(a, {})
            convs.append(c)
            if not c["ok"]:
                lines.append(f"  // {a.name}: NOT CONVERTED ({c['reason']})")
                continue
            lines.append(f"  // {a.name} (form P, {cf.path}:{a.line_start})")
            lines += ["  " + d for d in c["decls"]] + ["  " + x for x in c["logic"]] + [""]
            body_assert.append(f"    {c['eq']}: assert ({c['fail']} == 1'b0);")
            body_cover.append(f"    {c['cov']}: cover ({c['attempt_expr']});")
        lines += ["  always_comb begin"] + body_assert + body_cover + ["  end", "", "endmodule", ""]
        target = bind_target or cf.bind_target
        lines.append(f"bind {target} {fail_module_name(m)} #(.PMPNumChan(PMPNumChan), "
                     f".PMPNumRegions(PMPNumRegions)) {fail_instance(m)} (.*);")
        return "\n".join(lines) + "\n", convs

    lines.append(_rename_header(cf.header_text, fail_module_name(m)))
    lines.append("")
    lines += local_logic_lines(cf)
    pt = _port_types(cf)
    for a in cf.assertions:
        c = convert(a, pt)
        convs.append(c)
        if not c["ok"]:
            lines.append(f"  // {a.name}: NOT CONVERTED ({c['reason']})")
            lines.append("")
            continue
        lines.append(f"  // {a.name} (form {c['form']}, {cf.path}:{a.line_start}): {a.body}")
        lines += ["  " + d for d in c["decls"]] + ["  " + x for x in c["logic"]]
        lines.append(f"  {c['eq']}: assert property (@(posedge {c['clock']}) {c['fail']} == 1'b0);")
        lines.append(f"  {c['cov']}: cover property (@(posedge {c['clock']}) {c['attempt_expr']});")
        lines.append("")
    lines += ["endmodule", ""]
    target = bind_target or cf.bind_target
    params = (cf.bind_params + " ") if cf.bind_params else ""
    lines.append(f"bind {target} {fail_module_name(m)} {params}{fail_instance(m)} (.*);")
    return "\n".join(lines) + "\n", convs


def local_logic_lines(cf):
    """Local declarations, always_comb and assign items of the original checker, verbatim.

    Needed when a property reads a helper net, e.g. is_branch_cmp in
    assertions/final/ie_ex_bind.sv.
    """
    if not cf.local_items:
        return []
    out = [f"  // checker-local logic copied verbatim from {cf.path}"]
    for it in cf.local_items:
        out += ["  " + ln.strip() if i == 0 else ln.rstrip() for i, ln in enumerate(it.splitlines())]
    return out + [""]


def gen_harness(cf, convs):
    """Design-independent equivalence harness (sequential modules only)."""
    if cf.pmp_decls:
        return None
    out = [f"// GENERATED by metrics/common/checkers.py -- do not edit.",
           f"// Design-independent equivalence harness for '{cf.module}': every signal is a",
           f"// free input; no RTL is instantiated.",
           ""]
    by_name = {a.name: a for a in cf.assertions}
    for c in convs:
        if not c["ok"]:
            continue
        a = by_name[c["name"]]
        prop = a.property_text
        core = (["  " + d for d in c["decls"]] + ["  " + x for x in c["logic"]])
        clk = c["clock"]
        loc = local_logic_lines(cf)
        out += [_rename_header(cf.header_text, f"eqs_{a.name}")] + loc + ["  " + prop,
                f"  assume property ({a.name});"] + core + [
                f"  eq_sound: assert property (@(posedge {clk}) {c['fail']} == 1'b0);",
                "endmodule", ""]
        out += [_rename_header(cf.header_text, f"eqc_{a.name}")] + loc + ["  " + prop] + core + [
                f"  assume property (@(posedge {clk}) {c['fail']} == 1'b0);",
                f"  eq_complete: assert property ({a.name});",
                "endmodule", ""]
    return "\n".join(out) + "\n"


def raw_dir(m):
    return f"results/raw/{RAW_STAGE}/{m}"


def gen_equiv_tcl(m):
    f = f"{OUT_DIR}/{m}_fail_wires.sv"
    return ("# GENERATED by metrics/common/checkers.py. Run from the repo root:\n"
            f"#   bash jasper/run_jg.sh {RAW_STAGE} {m} {m}_equiv {OUT_DIR}/{m}_equiv.tcl\n"
            + tclgen.preamble(m, append=[f])
            + tclgen.prove_and_report(f"{raw_dir(m)}/{m}_equiv_results.txt")
            + "exit\n")


def gen_harness_tcl(m, convs):
    e = paths.load_modules()[m]
    pkg = e["rtl_files_in_order"][0]
    h = f"{OUT_DIR}/{m}_equiv_harness.sv"
    parts = ["# GENERATED by metrics/common/checkers.py. Run from the repo root:\n"
             f"#   bash jasper/run_jg.sh {RAW_STAGE} {m} {m}_harness {OUT_DIR}/{m}_harness.tcl\n"]
    for c in convs:
        if not c["ok"]:
            continue
        for kind in ("eqs", "eqc"):
            top = f"{kind}_{c['name']}"
            parts.append(f"\n# ---- {top}\n")
            parts.append(tclgen.preamble(m, files=[pkg, h], top=top, elaborate_options=""))
            parts.append(tclgen.prove_and_report(f"{raw_dir(m)}/harness_{top}.txt"))
    parts.append("exit\n")
    return "".join(parts)


def gen_smoke_tcl():
    """Smoke test on csr: help text of the Tcl commands used, then the csr equivalence run."""
    m = "csr"
    f = f"{OUT_DIR}/{m}_fail_wires.sv"
    return ("# GENERATED by metrics/common/checkers.py. Foundation smoke test (module csr).\n"
            f"#   bash jasper/run_jg.sh {RAW_STAGE} smoke smoke_foundation {OUT_DIR}/smoke_foundation.tcl\n"
            "# 1. help text of the commands the foundation scripts use (all appear in the BEC\n"
            "#    scripts; printed so the exact option syntax of this JasperGold version is on record)\n"
            "foreach c {analyze elaborate clock reset prove report} {\n"
            "  puts \"==== help $c\"\n"
            "  if {[catch {help $c} msg]} { puts \"help $c failed: $msg\" } else { puts $msg }\n"
            "}\n"
            + tclgen.preamble(m, append=[f])
            + "puts \"AQS_ROOT = $::AQS_ROOT\"\n"
            + tclgen.prove_and_report(f"{raw_dir('smoke')}/smoke_foundation_results.txt")
            + "exit\n")


def gen_run_script(cfs):
    """Shell script that runs all foundation JasperGold jobs one after another."""
    lines = ["#!/usr/bin/env bash",
             "# GENERATED by metrics/common/checkers.py. Run from the repo root:",
             f"#   bash {OUT_DIR}/run_foundation.sh            (all runs)",
             f"#   bash {OUT_DIR}/run_foundation.sh smoke      (smoke test only)",
             "set -u",
             'cd "$(dirname "${BASH_SOURCE[0]}")/../.."',
             f"bash jasper/run_jg.sh {RAW_STAGE} smoke smoke_foundation {OUT_DIR}/smoke_foundation.tcl",
             'if [ "${1:-all}" = "smoke" ]; then exit 0; fi']
    for m in cfs:
        lines.append(f"bash jasper/run_jg.sh {RAW_STAGE} {m} {m}_equiv {OUT_DIR}/{m}_equiv.tcl")
    for m, cf in cfs.items():
        if not cf.pmp_decls:
            lines.append(f"bash jasper/run_jg.sh {RAW_STAGE} {m} {m}_harness {OUT_DIR}/{m}_harness.tcl")
    return "\n".join(lines) + "\n"


CONV_COLUMNS = ["module", "name", "convertible", "form", "reason", "fail_wire", "eq_property",
                "cover_property", "fail_expr"]


def generate_all(write=True):
    cfs = load_checker_files()
    rows = []
    for m, cf in cfs.items():
        text, convs = gen_in_design(cf)
        if write:
            paths.write_text(f"{OUT_DIR}/{m}_fail_wires.sv", text)
            paths.write_text(f"{OUT_DIR}/{m}_equiv.tcl", gen_equiv_tcl(m))
            h = gen_harness(cf, convs)
            if h is not None:
                paths.write_text(f"{OUT_DIR}/{m}_equiv_harness.sv", h)
                paths.write_text(f"{OUT_DIR}/{m}_harness.tcl", gen_harness_tcl(m, convs))
        inst = fail_instance(m)
        for c in convs:
            rows.append({"module": m, "name": c["name"], "convertible": int(c["ok"]), "form": c["form"],
                         "reason": c["reason"], "fail_wire": f"{inst}.{c['fail']}" if c["ok"] else "",
                         "eq_property": f"{inst}.{c['eq']}" if c["ok"] else "",
                         "cover_property": f"{inst}.{c['cov']}" if c["ok"] else "",
                         "fail_expr": c["fail_expr"]})
    if write:
        paths.write_text(f"{OUT_DIR}/smoke_foundation.tcl", gen_smoke_tcl())
        paths.write_text(f"{OUT_DIR}/run_foundation.sh", gen_run_script(cfs))
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=CONV_COLUMNS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
        paths.write_text("results/inventory/checker_conversion.csv", buf.getvalue())
    return rows


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--bind-target" in argv:
        # variant for a renamed top (Trojan runs): python3 -m metrics.common.checkers
        #   --module cf --bind-target ibex_controller_trojan_Leak --out build/x.sv
        m = argv[argv.index("--module") + 1]
        tgt = argv[argv.index("--bind-target") + 1]
        out = argv[argv.index("--out") + 1]
        text, _ = gen_in_design(load_checker_files()[m], bind_target=tgt)
        paths.write_text(out, text)
        print("wrote", out)
        return 0
    rows = generate_all()
    ok = sum(r["convertible"] for r in rows)
    print(f"converted {ok}/{len(rows)} assertions; files in {OUT_DIR}/")
    for r in rows:
        if not r["convertible"]:
            print(f"  NOT converted: {r['module']}.{r['name']}: {r['reason']}")
    print("wrote results/inventory/checker_conversion.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
