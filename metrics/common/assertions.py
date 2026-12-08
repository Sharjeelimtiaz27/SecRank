"""Parse the security assertions into a structured inventory.

The expected total is derived from config/modules.json (68; the six group-3
sub-assertions of assertions/translated/ie_bind.sv are listed under
'excluded_assertions' and never parsed, NS31A IE group 3 is ie_SEC_3 of ie_ex).

Sources (never modified):
  * the bind file of each sequential module in config/modules.json
    (assertions/translated/<m>_bind.sv, assertions/final/ie_id_bind.sv,
    assertions/final/ie_ex_bind.sv), SVA
    ``property NAME; @(posedge clk) disable iff (D) BODY; endproperty`` and
    ``assert property (NAME);`` inside a checker module bound with
    ``bind <target> <checker> [#(...)] <inst> (.*);``
  * assertions/fpv/pmp_fpv.sv -- PMP wrapper with labelled immediate
    assertions ``a_pmp_SEC_n: assert (EXPR) else $error(...);``

JasperGold naming (from inputs/bec/fpv_baseline): unlabelled concurrent
assertions are reported as ``<top>.<inst>._assert_<k>`` where k is the
1-based position of the ``assert property`` statement in the checker module;
labelled immediate assertions are ``<top>.<label>``.

Checker-local logic (assertions/final/ie_ex_bind.sv): a checker module may
declare local nets (``logic is_branch_cmp;``) driven by ``always_comb`` /
``assign`` items from its ports. These items are kept verbatim in
CheckerFile.local_items (generators copy them into every derived checker),
the helper names referenced by an assertion go to ``local_signals``, and the
ports that drive those helpers are added to the assertion's ``signals``.
``cover property`` statements are counted (CheckerFile.covers) but are not
assertions.

Run:  python3 -m metrics.common.assertions   (writes results/inventory/assertions.csv)
"""
import csv
import io
import re
import sys
from dataclasses import dataclass, field, asdict

from . import paths
from .svtext import (clean, find_matching, identifier_refs, line_of, line_starts,
                     norm_ws, split_top_level, strip_outer_parens, top_level_positions,
                     unique, SV_KEYWORDS, tokenize)



def expected_total():
    """Number of assertions listed in config/modules.json (68)."""
    return sum(len(e["assertions"]) for e in paths.load_modules().values())


def excluded_assertions():
    """{module: [names]} of assertions listed as excluded in config/modules.json."""
    return {m: list(e.get("excluded_assertions", [])) for m, e in paths.load_modules().items()
            if e.get("excluded_assertions")}

TEMPORAL_PATTERNS = [
    ("$past", r"\$past\b"), ("$rose", r"\$rose\b"), ("$fell", r"\$fell\b"),
    ("$stable", r"\$stable\b"), ("$changed", r"\$changed\b"),
    ("$sampled", r"\$sampled\b"), ("##[range]", r"##\s*\["), ("##N", r"##\s*\d+"),
    ("[*", r"\[\s*\*"), ("[->", r"\[\s*->"), ("[=", r"\[\s*="),
    ("throughout", r"\bthroughout\b"), ("within", r"\bwithin\b"),
    ("intersect", r"\bintersect\b"), ("until", r"\b(s_)?until(_with)?\b"),
    ("eventually", r"\b(s_)?eventually\b"), ("nexttime", r"\b(s_)?nexttime\b"),
    ("always", r"\b(s_)?always\b"), ("first_match", r"\bfirst_match\b"),
]


@dataclass
class Port:
    direction: str
    type_text: str
    name: str
    line: int


@dataclass
class Assertion:
    module: str                 # logical module key (csr, cf, ...)
    name: str                   # csr_SEC_1, a_pmp_SEC_3, ...
    index: int                  # 1-based order of assert statements in the file
    jg_suffix: str              # u_csr_assert._assert_1  or  a_pmp_SEC_3
    jg_name: str                # <top>.<jg_suffix> as in the clean-RTL report
    source_file: str
    line_start: int             # first line of the property / assert
    line_end: int
    assert_line: int            # line of the assert statement
    kind: str                   # concurrent | immediate
    clock: str                  # 'posedge clk_i' or ''
    clock_signal: str
    disable_iff: str
    body: str                   # property body without clock / disable iff
    implication: str            # |-> | |=> | none
    antecedent: str
    consequent: str             # with any leading ##N kept
    consequent_delay: int       # N of a leading ##N in the consequent (0 if none)
    temporal_ops: list = field(default_factory=list)
    signals: list = field(default_factory=list)        # identifiers that are signals in scope
    signal_fields: list = field(default_factory=list)  # dotted struct field refs
    constants: list = field(default_factory=list)      # package constants / enum values
    bind_target: str = ""
    checker_module: str = ""
    instance: str = ""
    property_text: str = ""     # the original property ... endproperty text (verbatim)
    local_signals: list = field(default_factory=list)  # checker-local helper nets referenced


@dataclass
class CheckerFile:
    """One assertion source file (bind file or PMP wrapper)."""
    module: str
    path: str
    checker_module: str
    header_text: str            # 'module X ... );' verbatim (comments kept)
    ports: list
    bind_target: str
    bind_params: str            # '#(...)' text or ''
    instance: str
    assertions: list
    pmp_decls: list = field(default_factory=list)  # PMP only: (type_text, name, unpacked_dims)
    local_items: list = field(default_factory=list)  # verbatim local decls / always_comb / assign
    local_names: list = field(default_factory=list)  # names of checker-local nets
    local_deps: dict = field(default_factory=dict)   # local name -> ports it depends on
    covers: int = 0                                  # 'cover property' statements (not assertions)


def _parse_header(raw, cl, mod_kw_pos):
    """Return (name, header_end_index, ports) for an ANSI module header."""
    m = re.compile(r"module\s+(\w+)").match(cl, mod_kw_pos)
    name = m.group(1)
    i = m.end()
    starts = line_starts(cl)
    # skip 'import pkg::*;' items and '#( ... )'
    while True:
        mi = re.compile(r"\s*import\s+[\w:*,\s]+;").match(cl, i)
        if mi:
            i = mi.end()
            continue
        mp = re.compile(r"\s*#\s*\(").match(cl, i)
        if mp:
            j = find_matching(cl, mp.end() - 1)
            i = j + 1
            continue
        break
    mo = re.compile(r"\s*\(").match(cl, i)
    ports = []
    if mo:
        po = mo.end() - 1
        pc = find_matching(cl, po)
        plist = cl[po + 1:pc]
        offset = po + 1
        pos = 0
        for part in split_top_level(plist, ","):
            seg_start = offset + pos
            pos += len(part) + 1
            txt = norm_ws(part)
            if not txt:
                continue
            mm = re.match(r"(input|output|inout)\s+(.*?)\s*\b(\w+)\s*((?:\[[^\]]*\]\s*)*)$", txt)
            if not mm:
                continue
            lead = len(part) - len(part.lstrip())
            ports.append(Port(mm.group(1), (mm.group(2) + (" " + mm.group(4) if mm.group(4) else "")).strip(),
                              mm.group(3), line_of(starts, seg_start + lead)))
        end = cl.index(";", pc) + 1
    else:
        end = cl.index(";", i) + 1
    return name, end, ports


def _sampled_ops(text):
    ops = []
    for label, pat in TEMPORAL_PATTERNS:
        if re.search(pat, text):
            ops.append(label)
    return ops


def _classify_refs(expr_texts, signal_names):
    sigs, fields, consts = [], [], []
    for t in expr_texts:
        for r in identifier_refs(t):
            if r.name in signal_names and not r.pkg_scoped:
                sigs.append(r.name)
                if "." in r.path:
                    fields.append(r.path)
            else:
                consts.append(r.name)
    return unique(sigs), unique(fields), unique(consts)


def split_implication(body):
    """(antecedent, op, consequent) at the first top-level |-> or |=>."""
    for pos, op in top_level_positions(body, ["|->", "|=>"]):
        return norm_ws(body[:pos]), op, norm_ws(body[pos + 3:])
    return "", "none", norm_ws(body)


def leading_delay(cons):
    m = re.match(r"##\s*(\d+)\s*(.*)$", cons, re.S)
    if m:
        return int(m.group(1)), m.group(2).strip()
    return 0, cons


_COVER_RE = re.compile(r"(?:\b\w+\s*:\s*)?\bcover\s+property\s*\(")
_ASSERT_STMT_RE = re.compile(r"(?:\b\w+\s*:\s*)?\bassert\s+property\s*\(\s*\w+\s*\)\s*;")
_ITEM_RE = re.compile(r"\s*(always_comb|always_ff|always|assign|logic|bit|wire)\b")


def _block_end(cl, i):
    """End offset of the procedural statement starting at cl[i] (begin/end aware)."""
    m = re.compile(r"\s*begin\b").match(cl, i)
    if not m:
        return cl.index(";", i) + 1
    depth = 0
    for t in re.finditer(r"\bbegin\b|\bend\b", cl[i:]):
        depth += 1 if t.group(0) == "begin" else -1
        if depth == 0:
            return i + t.end()
    raise ValueError("unbalanced begin/end in checker-local logic")


def _local_logic(raw, cl, body_start, body_end, port_names):
    """Checker-local items of a bind checker module.

    Returns (items, names, deps, covers):
      items  verbatim source of local declarations, always_comb/always_ff and assign items
      names  local net names (declared in the checker body, not ports)
      deps   local name -> sorted ports it depends on (transitively through other locals)
      covers number of 'cover property' statements (they are not assertions)
    """
    spans = []
    for m in re.finditer(r"\bproperty\s+\w+\s*;.*?\bendproperty\b", cl[body_start:body_end], re.S):
        spans.append((body_start + m.start(), body_start + m.end()))
    for m in _ASSERT_STMT_RE.finditer(cl, body_start, body_end):
        spans.append((m.start(), m.end()))
    covers = 0
    for m in _COVER_RE.finditer(cl, body_start, body_end):
        pc = find_matching(cl, m.end() - 1)
        spans.append((m.start(), cl.index(";", pc) + 1))
        covers += 1

    items, names, procs = [], [], []
    i = body_start
    while i < body_end:
        inside = [b for a, b in spans if a <= i < b]
        if inside:
            i = inside[0]
            continue
        m = _ITEM_RE.match(cl, i)
        if not m or (m.start(1) > 0 and re.match(r"\w", cl[m.start(1) - 1])):
            i += 1
            continue
        start, kw = m.start(1), m.group(1)
        if kw in ("logic", "bit", "wire"):
            end = cl.index(";", start) + 1
            decl = re.sub(r"^(logic|bit|wire)\s*(signed\s*)?(\[[^\]]*\]\s*)*", "", norm_ws(cl[start:end - 1]))
            for part in split_top_level(decl, ","):
                nm = re.match(r"\s*([A-Za-z_]\w*)", part)
                if nm and nm.group(1) not in port_names:
                    names.append(nm.group(1))
        elif kw == "assign":
            end = cl.index(";", start) + 1
            procs.append(cl[start:end])
        else:
            j = m.end(1)
            if kw != "always_comb":
                mo = re.compile(r"\s*@\s*\(").match(cl, j)
                if mo:
                    j = find_matching(cl, mo.end() - 1) + 1
            end = _block_end(cl, j)
            procs.append(cl[start:end])
        items.append(raw[start:end])
        i = end
    names = unique(names)
    direct = {n: set() for n in names}
    for it in procs:
        refs = {r.name for r in identifier_refs(it) if not r.pkg_scoped}
        for n in names:
            if re.search(r"\b" + re.escape(n) + r"\s*(?:\[[^\]]*\]\s*)*(?:<=|=)(?!=)", it):
                direct[n] |= refs - {n}
    deps = {}
    for n in names:
        seen, todo, ports = set(), [n], set()
        while todo:
            x = todo.pop()
            if x in seen:
                continue
            seen.add(x)
            for r in direct.get(x, ()):
                if r in port_names:
                    ports.add(r)
                elif r in direct:
                    todo.append(r)
        deps[n] = sorted(ports)
    return items, names, deps, covers


def parse_bind_file(module, rel_path, top):
    raw = paths.read_text(rel_path)
    cl = clean(raw)
    starts = line_starts(cl)
    mk = re.search(r"\bmodule\s+\w+", cl)
    cname, hdr_end, ports = _parse_header(raw, cl, mk.start())
    header_text = raw[mk.start():hdr_end]
    port_names = {p.name for p in ports}

    props = {}
    for m in re.finditer(r"\bproperty\s+(\w+)\s*;(.*?)\bendproperty\b", cl, re.S):
        props[m.group(1)] = (m.start(), m.end(), m.group(2), m.start(2))
    asserts = []
    for m in re.finditer(r"(?:(\w+)\s*:\s*)?\bassert\s+property\s*\(\s*(\w+)\s*\)\s*;", cl):
        asserts.append((m.group(1), m.group(2), m.start(), m.end()))

    mb = re.search(r"\bbind\s+(\w+)\s+(\w+)\s*(#\s*\((?:[^()]|\([^()]*\))*\))?\s*(\w+)\s*\(\s*\.\*\s*\)\s*;", cl, re.S)
    if not mb:
        raise ValueError(f"{rel_path}: no 'bind <target> <checker> <inst> (.*);' found")
    bind_target, bind_checker, bind_params, inst = mb.group(1), mb.group(2), (mb.group(3) or ""), mb.group(4)
    if bind_checker != cname:
        raise ValueError(f"{rel_path}: bind uses {bind_checker}, file defines {cname}")
    body_end = re.compile(r"\bendmodule\b").search(cl, hdr_end).start()
    local_items, local_names, local_deps, n_covers = _local_logic(raw, cl, hdr_end, body_end, port_names)

    out = []
    for k, (label, pname, a_start, a_end) in enumerate(asserts, start=1):
        if pname not in props:
            raise ValueError(f"{rel_path}: assert property ({pname}) has no property definition")
        p_start, p_end, ptext, ptext_pos = props[pname]
        body = ptext.strip()
        if body.endswith(";"):
            body = body[:-1]
        clock = ""
        mclk = re.match(r"\s*@\s*\(", body)
        if mclk:
            ce = find_matching(body, mclk.end() - 1)
            clock = norm_ws(body[mclk.end():ce])
            body = body[ce + 1:]
        dis = ""
        mdis = re.match(r"\s*disable\s+iff\s*\(", body)
        if mdis:
            de = find_matching(body, mdis.end() - 1)
            dis = norm_ws(body[mdis.end():de])
            body = body[de + 1:]
        body = norm_ws(body)
        ante, op, cons = split_implication(body)
        delay, _core = leading_delay(cons)
        # signals are taken from the property body only; the clock and
        # disable-iff signals have their own columns.
        sigs, fields, consts = _classify_refs([ante, cons] if op != "none" else [body], port_names)
        # helper nets local to the checker: keep their names, add the ports that drive them
        loc = [c for c in consts if c in local_deps]
        consts = [c for c in consts if c not in local_deps]
        if loc:
            for it in local_items:
                consts += [r.name for r in identifier_refs(clean(it))
                           if r.name not in port_names and r.name not in local_deps]
            consts = unique(consts)
            sigs = unique(sigs + [p for n in loc for p in local_deps[n]])
        clock_sig = clock.split()[-1] if clock else ""
        jg_suffix = f"{inst}.{label}" if label else f"{inst}._assert_{k}"
        out.append(Assertion(
            module=module, name=pname, index=k, jg_suffix=jg_suffix, jg_name=f"{top}.{jg_suffix}",
            source_file=rel_path, line_start=line_of(starts, p_start), line_end=line_of(starts, p_end),
            assert_line=line_of(starts, a_start), kind="concurrent", clock=clock, clock_signal=clock_sig,
            disable_iff=dis, body=body, implication=op, antecedent=ante, consequent=cons,
            consequent_delay=delay, temporal_ops=_sampled_ops(body), signals=sigs,
            signal_fields=fields, constants=consts, bind_target=bind_target,
            checker_module=cname, instance=inst, property_text=raw[p_start:p_end],
            local_signals=loc))
    return CheckerFile(module, rel_path, cname, header_text, ports, bind_target,
                       norm_ws(bind_params), inst, out, local_items=local_items,
                       local_names=local_names, local_deps=local_deps, covers=n_covers)


def _pmp_decls(cl, body_start, body_end):
    """Free-signal declarations of the PMP wrapper: (type, name, unpacked)."""
    decls = []
    seg = cl[body_start:body_end]
    for stmt in seg.split(";"):
        s = norm_ws(stmt)
        if not s or s.startswith(("ibex_pmp", "always", "assign", "parameter", "localparam")):
            continue
        m = re.match(r"([A-Za-z_][\w:]*(?:\s*\[[^\]]*\])*)\s+(\w+)\s*((?:\[[^\]]*\]\s*)*)$", s)
        if m and m.group(1).split()[0] not in SV_KEYWORDS - {"logic"}:
            decls.append((norm_ws(m.group(1)), m.group(2), norm_ws(m.group(3))))
    return decls


def parse_pmp_wrapper(module, rel_path, top):
    raw = paths.read_text(rel_path)
    cl = clean(raw)
    starts = line_starts(cl)
    mk = re.search(r"\bmodule\s+\w+", cl)
    cname, hdr_end, _ports = _parse_header(raw, cl, mk.start())
    header_text = raw[mk.start():hdr_end]
    inst_pos = re.search(r"\bibex_pmp\s*#", cl).start()
    decls = _pmp_decls(cl, hdr_end, inst_pos)
    names = {d[1] for d in decls}
    out = []
    k = 0
    for m in re.finditer(r"\b(\w+)\s*:\s*assert\s*\(", cl):
        k += 1
        label = m.group(1)
        po = m.end() - 1
        pc = find_matching(cl, po)
        expr = norm_ws(cl[po + 1:pc])
        semi = cl.index(";", pc)
        ante, cons, impl = "", "", "none"
        # recognise the boolean implication form  !(A) || B
        if expr.startswith("!"):
            rest = expr[1:].lstrip()
            if rest.startswith("("):
                e = find_matching(rest, 0)
                tail = rest[e + 1:].strip()
                if tail.startswith("||"):
                    ante = norm_ws(rest[1:e])
                    cons = strip_outer_parens(tail[2:])
        sigs, fields, consts = _classify_refs([expr], names)
        out.append(Assertion(
            module=module, name=label, index=k, jg_suffix=label, jg_name=f"{top}.{label}",
            source_file=rel_path, line_start=line_of(starts, m.start()), line_end=line_of(starts, semi),
            assert_line=line_of(starts, m.start()), kind="immediate", clock="", clock_signal="",
            disable_iff="", body=expr, implication=impl, antecedent=ante, consequent=cons,
            consequent_delay=0, temporal_ops=[], signals=sigs, signal_fields=fields,
            constants=consts, bind_target="", checker_module=cname, instance="",
            property_text=raw[m.start():semi + 1]))
    return CheckerFile(module, rel_path, cname, header_text, [], top, "", "", out, pmp_decls=decls)


def load_checker_files():
    """Parse every assertion file of config/modules.json (sorted module keys)."""
    mods = paths.load_modules()
    files = {}
    for m in sorted(mods):
        e = mods[m]
        if e["combinational"]:
            files[m] = parse_pmp_wrapper(m, e["bind_file"], e["top"])
        else:
            files[m] = parse_bind_file(m, e["bind_file"], e["top"])
    return files


def load_all():
    """List of all Assertion objects (module order = sorted keys, then file order)."""
    out = []
    for cf in load_checker_files().values():
        out.extend(cf.assertions)
    return out


def check_against_config(assertions):
    """Return a list of problems (empty = inventory agrees with modules.json)."""
    mods = paths.load_modules()
    problems = []
    by_mod = {}
    for a in assertions:
        by_mod.setdefault(a.module, []).append(a.name)
    for m, e in mods.items():
        if by_mod.get(m, []) != e["assertions"]:
            problems.append(f"{m}: parsed {by_mod.get(m)} != modules.json {e['assertions']}")
    return problems


CSV_COLUMNS = [
    "module", "name", "index", "jg_name", "kind", "clock", "disable_iff", "implication",
    "antecedent", "consequent", "consequent_delay", "temporal_ops", "signals",
    "signal_fields", "constants", "source_file", "line_start", "line_end", "assert_line",
    "bind_target", "checker_module", "instance", "local_signals",
]


def to_csv(assertions):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n")
    w.writeheader()
    for a in assertions:
        d = asdict(a)
        row = {k: d[k] for k in CSV_COLUMNS}
        for k in ("temporal_ops", "signals", "signal_fields", "constants", "local_signals"):
            row[k] = ";".join(row[k])
        w.writerow(row)
    return buf.getvalue()


def main(argv=None):
    a = load_all()
    problems = check_against_config(a)
    paths.write_text("results/inventory/assertions.csv", to_csv(a))
    counts = {}
    for x in a:
        counts[x.module] = counts.get(x.module, 0) + 1
    for m in sorted(counts):
        print(f"{m:4} {counts[m]:3}")
    exp = expected_total()
    print(f"total {len(a)} (expected {exp} from config/modules.json)")
    for m, names in excluded_assertions().items():
        print(f"excluded ({m}, not parsed, not counted): {', '.join(names)}")
    for p in problems:
        print("PROBLEM:", p)
    if len(a) != exp or problems:
        return 1
    print("wrote results/inventory/assertions.csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
