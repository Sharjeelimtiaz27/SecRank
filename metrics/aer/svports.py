"""ANSI module-header parsing and an internal-read check for the AER miter generator.

parse_header(file, module)
    Parameters (full declaration text) and ports (direction, packed type text,
    name, unpacked dimensions) of an RTL module, from the comment-free source.
    The miter re-declares the top's ports with exactly this text.

internal_reads(design, module, name, elab=None)
    Source lines inside `module` that read `name`.  Conservative: every
    occurrence that is not clearly an assignment target or an output
    connection of a sub-instance counts as a read.  Macro arguments such as
    `ASSERT(...) and `DV_FCOV_SIGNAL(...) are skipped, because the stubs in
    rtl/stubs expand them to nothing.  With `elab`
    (metrics.common.elab.Elaboration) each line is tagged live/dead/unknown.

Why the read check matters: for PMP the miter applies the test signal to an
output port at the instance boundary (the net between u_dut and its
consumers; sequential modules use a modified copy, see gen_aer.gen_dut_copy).
That equals tampering the port inside the module only if no logic inside the
module reads the port.  Outputs read inside are reported, so the tamper point
is documented for every (assertion, signal) pair.
"""
import re
from dataclasses import dataclass, field

from metrics.common import paths
from metrics.common.svtext import (ASSIGN_OPS, SV_KEYWORDS, clean, find_matching, line_of,
                                   line_starts, norm_ws, split_top_level, tokenize)


@dataclass
class HdrPort:
    direction: str      # input | output | inout
    type_text: str      # packed type, e.g. 'logic [31:0]', 'ibex_pkg::pc_sel_e' ('logic' if implicit)
    name: str
    unpacked: str       # '' or e.g. '[PMPNumRegions]'
    line: int

    def decl(self, new_name=None, direction=None):
        """Declaration text: '[direction ]type name[ unpacked]'."""
        d = (direction + " ") if direction else ""
        u = (" " + self.unpacked) if self.unpacked else ""
        return f"{d}{self.type_text} {new_name or self.name}{u}"

    def unpacked_size(self):
        """Size expression of a single unpacked dimension '[N]' ('' if none).

        Only the '[N]' size form is supported; '[a:b]' or several unpacked
        dimensions raise ValueError rather than produce a wrong miter.
        """
        if not self.unpacked:
            return ""
        m = re.fullmatch(r"\[\s*([^\[\]:]+?)\s*\]", self.unpacked)
        if not m:
            raise ValueError(f"port {self.name}: unpacked dimension {self.unpacked!r} is not a single "
                             f"'[N]' size; the AER generator does not support it")
        return m.group(1)


@dataclass
class HdrParam:
    name: str
    text: str           # 'parameter int unsigned X = 4'
    ids: list = field(default_factory=list)   # identifiers used in the type / default


@dataclass
class Header:
    module: str
    file: str
    params: list
    ports: list
    module_kw_pos: int = -1     # offset of the 'module' keyword (cleaned text = raw offsets)
    ports_close: int = -1       # offset of the ')' that closes the port list (-1: none)
    header_end: int = -1        # offset just after the ';' that ends the header

    def port(self, name):
        for p in self.ports:
            if p.name == name:
                return p
        return None

    def param(self, name):
        for p in self.params:
            if p.name == name:
                return p
        return None


def _ids(text):
    return [t.text for t in tokenize(text) if t.kind == "id" and t.text not in SV_KEYWORDS]


def _parse_params(ptxt):
    out = []
    last_kw, last_type = "parameter", ""
    for seg in split_top_level(ptxt, ","):
        s = norm_ws(seg)
        if not s:
            continue
        m = re.match(r"^(?:(parameter|localparam)\s+)?(.*?)\b([A-Za-z_]\w*)\s*((?:\[[^\]]*\]\s*)*)=\s*(.*)$",
                     s, re.S)
        if not m:
            raise ValueError(f"cannot parse parameter declaration {s!r}")
        kw, typ, name, unp, default = m.group(1), m.group(2).strip(), m.group(3), m.group(4).strip(), m.group(5)
        if kw:
            last_kw, last_type = kw, typ
        else:
            typ = typ or last_type
            kw = last_kw
        text = norm_ws(f"{kw} {typ} {name}{(' ' + unp) if unp else ''} = {default}")
        out.append(HdrParam(name, text, _ids(typ + " " + unp + " " + default)))
    return out


def _parse_ports(cl, starts, po, pc):
    ports = []
    last_dir, last_type = "input", "logic"
    pos = po + 1
    for part in split_top_level(cl[po + 1:pc], ","):
        seg_start = pos + (len(part) - len(part.lstrip()))
        pos += len(part) + 1
        s = norm_ws(part)
        if not s:
            continue
        m = re.match(r"^(?:(input|output|inout)\b\s*)?(.*?)\s*\b([A-Za-z_]\w*)\s*((?:\[[^\]]*\]\s*)*)$", s)
        if not m:
            raise ValueError(f"cannot parse port declaration {s!r}")
        d, typ, name, unp = m.group(1), m.group(2).strip(), m.group(3), norm_ws(m.group(4))
        if d:
            typ = typ or "logic"          # 'input csr_op_en_i' = implicit 1-bit logic
            last_dir, last_type = d, typ
        else:
            # ANSI rule: a bare name inherits direction and type of the previous port
            if typ:
                raise ValueError(f"port {name}: type without direction is not supported ({s!r})")
            d, typ = last_dir, last_type
        typ = re.sub(r"^(wire|var)\s+", "", typ) or "logic"
        if typ in ("wire", "var"):
            typ = "logic"
        ports.append(HdrPort(d, typ, name, unp, line_of(starts, seg_start)))
    return ports


def parse_header(rel_file, module):
    """Header of `module` in `rel_file` (comment-free, `ifdef resolved as the BEC runs)."""
    cl = clean(paths.read_text(rel_file))
    starts = line_starts(cl)
    m = re.search(r"\bmodule\s+" + re.escape(module) + r"\b", cl)
    if not m:
        raise ValueError(f"module {module} not found in {rel_file}")
    i = m.end()
    params = []
    while True:
        mi = re.compile(r"\s*import\s+[\w:*,\s]+;").match(cl, i)
        if mi:
            i = mi.end()
            continue
        mp = re.compile(r"\s*#\s*\(").match(cl, i)
        if mp:
            j = find_matching(cl, mp.end() - 1)
            params = _parse_params(cl[mp.end():j])
            i = j + 1
            continue
        break
    mo = re.compile(r"\s*\(").match(cl, i)
    if not mo:
        # no port list (e.g. the PMP wrapper ibex_pmp_fpv): 'module X #(...);'
        end = cl.index(";", i) + 1
        return Header(module, rel_file, params, [], m.start(), -1, end)
    po = mo.end() - 1
    pc = find_matching(cl, po)
    end = cl.index(";", pc) + 1
    return Header(module, rel_file, params, _parse_ports(cl, starts, po, pc), m.start(), pc, end)


def needed_params(header, texts):
    """Parameters of `header` used (transitively) by the given type texts, in header order."""
    names = {p.name for p in header.params}
    want = set()
    stack = [i for t in texts for i in _ids(t) if i in names]
    while stack:
        n = stack.pop()
        if n in want:
            continue
        want.add(n)
        stack.extend(i for i in header.param(n).ids if i in names)
    return [p for p in header.params if p.name in want]


# Internal reads of a port.

_STMT_PREV = {";", "begin", "end", "else", ":", ")", "assign", "default", "always_comb",
              "always_latch", "endcase", "join"}


def _skip_macro(toks, i):
    """Index after the argument list of a macro invocation at toks[i] (`NAME(...))."""
    n = len(toks)
    d = 0
    j = i + 1
    while j < n:
        if toks[j].text == "(":
            d += 1
        elif toks[j].text == ")":
            d -= 1
            if d == 0:
                break
        j += 1
    return j + 1


def module_tokens(design, module):
    mod = design.modules[module]
    cl = design._clean[mod.file]
    starts = line_starts(cl)
    return tokenize(cl[mod.body_start:mod.body_end], base_pos=mod.body_start,
                    base_line=line_of(starts, mod.body_start))


def classify_occurrences(design, module, name):
    """[(token, 'read' | 'write')] for every occurrence of `name` in the body of `module`.

    'write' is a statement-level assignment target (``name[...] = / <= ...``) or the
    expression of a connection ``.port(name)`` to an output port of a sub-instance.
    Everything else counts as 'read', which errs on the safe side.  Identifiers
    after '.' (port names, struct fields) and macro arguments are not occurrences.
    """
    mod = design.modules[module]
    toks = module_tokens(design, module)
    n = len(toks)
    out_ranges = []
    for inst in mod.instances:
        sub = design.modules.get(inst.module)
        for port, (_expr, l0, l1) in inst.conns.items():
            if sub is not None and port in sub.ports and sub.ports[port].direction == "output":
                out_ranges.append((l0, l1, port))
    res = []
    depth = 0
    i = 0
    while i < n:
        t = toks[i]
        if t.kind == "dir" and i + 1 < n and toks[i + 1].text == "(":
            i = _skip_macro(toks, i)
            continue
        if t.text == "(":
            depth += 1
        elif t.text == ")":
            depth -= 1
        if t.kind == "id" and t.text == name and not (i > 0 and toks[i - 1].text == "."):
            prev = toks[i - 1].text if i > 0 else ";"
            stmt_start = prev in _STMT_PREV or (
                i >= 2 and toks[i - 1].kind == "id" and toks[i - 2].text == ":")   # 'begin : label'
            j = i + 1
            while j < n:
                if toks[j].text == "[":
                    d = 0
                    while j < n:
                        if toks[j].text == "[":
                            d += 1
                        elif toks[j].text == "]":
                            d -= 1
                            if d == 0:
                                break
                        j += 1
                    j += 1
                    continue
                if toks[j].text == "." and j + 1 < n and toks[j + 1].kind == "id":
                    j += 2
                    continue
                break
            nxt = toks[j].text if j < n else ""
            is_write = depth == 0 and nxt in ASSIGN_OPS and stmt_start
            if not is_write and depth > 0 and nxt == ")" and i >= 3 and toks[i - 1].text == "("                     and toks[i - 3].text == ".":
                for (l0, l1, port) in out_ranges:
                    if l0 <= t.line <= l1 and toks[i - 2].text == port:
                        is_write = True
                        break
            res.append((t, "write" if is_write else "read"))
        i += 1
    return res


def internal_reads(design, module, name, elab=None):
    """[(line, elab_status or None)] of the occurrences of `name` in `module` that are reads."""
    nodes = elab.nodes_of(module) if elab is not None else None
    out = []
    for t, kind in classify_occurrences(design, module, name):
        if kind != "read":
            continue
        st = None
        if nodes is not None:
            from metrics.common.elab import status_in
            st = status_in(nodes, [t.line])
        out.append((t.line, st))
    return out
