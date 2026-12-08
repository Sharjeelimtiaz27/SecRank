"""Lightweight RTL model: ports, declarations, instances, assignment sites.

This is not a SystemVerilog elaborator but a line-preserving scanner. It
handles the Ibex RTL used here, with these limits:

* Comments are removed and `ifdef/`ifndef branches are resolved with no
  macros defined (the BEC scripts pass no +define+). Macro bodies are not
  expanded (Ibex only uses no-op assertion/coverage macros from rtl/stubs).
* The scanner itself reports driver sites in both branches of a
  parameter-dependent ``if``/``case``/``for``. Elaboration status is added
  by ``Design.elaborate(top)`` (metrics/common/elab.py): it resolves constant
  branch conditions with the default parameters of the top and the
  overrides written on every instance, and ``direct_sites``/``driver_closure``
  with ``elab=`` tag every site ``elab`` = live / dead / unknown. Each site
  also records the enclosing named ``begin : label`` blocks.
* Assignments inside functions/tasks are reported like any other
  assignment (their LHS is a local name, so they rarely match a signal).
* An "assignment site" is a statement ``LHS op RHS;`` with op one of
  = <= += ... at parenthesis depth 0, plus ``assign`` statements and
  declarations with an initialiser. The LHS signal is the identifier
  directly left of the operator (selects and .fields are allowed;
  {a, b} concatenations give every identifier inside the braces).
* Instance outputs: ``.port (expr)`` connections to an output port of a
  known sub-module drive every identifier in ``expr``.
"""
import re
from dataclasses import dataclass, field

from . import paths
from .elab import DEAD, Elaboration, header_params, package_env, status_in
from .svtext import (ASSIGN_OPS, SV_KEYWORDS, clean, find_matching, line_of, line_starts,
                     norm_ws, split_top_level, tokenize)


@dataclass
class RtlPort:
    name: str
    direction: str
    type_text: str
    line: int


@dataclass
class Instance:
    module: str
    name: str
    line_start: int
    line_end: int
    conns: dict = field(default_factory=dict)   # port -> (expr_text, line_start, line_end)


@dataclass
class AssignSite:
    lhs: list            # base identifiers assigned
    lhs_text: str
    rhs_text: str
    line_start: int
    line_end: int
    kind: str            # assign | procedural | decl_init
    blocks: str          # enclosing named blocks, e.g. 'gen_shadow'


@dataclass
class RtlModule:
    name: str
    file: str
    ports: dict          # name -> RtlPort
    decls: dict          # name -> line
    instances: list
    assigns: list
    body_start: int      # offset in cleaned text
    body_end: int
    params: list = field(default_factory=list)   # header parameters [(name, expr_tokens)]


_DECL_TYPES = {"logic", "wire", "reg", "bit", "byte", "int", "integer", "tri", "var"}


def _header_ports(cl, starts, name_end):
    """Parse ANSI header (import / #() / (ports) ;). Returns (ports, end_offset)."""
    i = name_end
    while True:
        mi = re.compile(r"\s*import\s+[\w:*,\s]+;").match(cl, i)
        if mi:
            i = mi.end()
            continue
        mp = re.compile(r"\s*#\s*\(").match(cl, i)
        if mp:
            i = find_matching(cl, mp.end() - 1) + 1
            continue
        break
    ports = {}
    mo = re.compile(r"\s*\(").match(cl, i)
    if mo:
        po = mo.end() - 1
        pc = find_matching(cl, po)
        txt = cl[po + 1:pc]
        pos = po + 1
        last_dir, last_type = "input", "logic"
        for part in split_top_level(txt, ","):
            s = norm_ws(part)
            seg = pos + (len(part) - len(part.lstrip()))
            pos += len(part) + 1
            if not s:
                continue
            m = re.match(r"(?:(input|output|inout)\s+)?(.*?)\s*\b(\w+)\s*((?:\[[^\]]*\]\s*)*)$", s)
            if not m:
                continue
            d = m.group(1) or last_dir
            t = m.group(2) if m.group(1) else (m.group(2) or last_type)
            last_dir, last_type = d, t
            ports[m.group(3)] = RtlPort(m.group(3), d, norm_ws(t + " " + m.group(4)), line_of(starts, seg))
        end = cl.index(";", pc) + 1
    else:
        end = cl.index(";", i) + 1
    return ports, end


def _scan_body(cl, starts, b0, b1, known_modules):
    toks = tokenize(cl[b0:b1], base_pos=b0, base_line=line_of(starts, b0))
    assigns, decls, instances = [], {}, []
    n = len(toks)
    paren = brack = brace = 0
    in_rhs = False
    stmt_start = 0           # token index where the current statement began
    lhs_info = None
    blocks = []              # stack of labels (None for unnamed begin)
    i = 0

    def blocks_str():
        return "/".join(b for b in blocks if b)

    while i < n:
        t = toks[i]
        x = t.text
        # Instance  <module> [#(...)] <name> ( ... ) ;  at a statement start.
        # Modules not defined in the analyzed files (black-boxed prim_*) are
        # still recorded; their port directions are unknown.
        if (not in_rhs and paren == 0 and i == stmt_start and t.kind == "id" and x not in SV_KEYWORDS
                and i + 1 < n and (toks[i + 1].text == "#" or (toks[i + 1].kind == "id" and i + 2 < n
                                                                and toks[i + 2].text == "("))):
            j = i + 1
            if toks[j].text == "#":
                # skip #( ... )
                d = 0
                while j < n:
                    if toks[j].text == "(":
                        d += 1
                    elif toks[j].text == ")":
                        d -= 1
                        if d == 0:
                            break
                    j += 1
                j += 1
            if j + 1 < n and toks[j].kind == "id" and toks[j + 1].text == "(":
                inst_name = toks[j].text
                po = toks[j + 1].pos
                pc = find_matching(cl, po)
                inner = cl[po + 1:pc]
                conns = {}
                for mc in re.finditer(r"\.\s*(\w+)\s*\(", inner):
                    a = po + 1 + mc.end() - 1
                    b = find_matching(cl, a)
                    conns[mc.group(1)] = (norm_ws(cl[a + 1:b]), line_of(starts, a), line_of(starts, b))
                semi = cl.index(";", pc)
                instances.append(Instance(x, inst_name, t.line, line_of(starts, semi), conns))
                # jump past the instance
                while i < n and toks[i].pos < semi:
                    i += 1
                i += 1
                stmt_start = i
                continue
        if x in ("(",):
            paren += 1
        elif x == ")":
            paren -= 1
            if paren == 0 and not in_rhs:
                stmt_start = i + 1
        elif x == "[":
            brack += 1
        elif x == "]":
            brack -= 1
        elif x in ("{", "'{"):
            brace += 1
        elif x == "}":
            brace -= 1
        elif x == "begin" and not in_rhs:
            label = None
            if i + 2 < n and toks[i + 1].text == ":" and toks[i + 2].kind == "id":
                label = toks[i + 2].text
                i += 2
            blocks.append(label)
            stmt_start = i + 1
        elif x in ("end", "endcase", "endfunction", "endtask", "endgenerate", "else", "join") and not in_rhs:
            if x == "end" and blocks:
                blocks.pop()
                if i + 2 < n and toks[i + 1].text == ":" and toks[i + 2].kind == "id":
                    i += 2
            stmt_start = i + 1
        elif x == ":" and not in_rhs and paren == 0 and brack == 0 and brace == 0:
            stmt_start = i + 1      # case label / named block
        elif x == ";" and paren == 0:
            if in_rhs and lhs_info is not None:
                lhs_ids, lhs_text, k0, kind, rhs_start = lhs_info
                rhs = cl[toks[rhs_start].pos:t.pos] if rhs_start < i else ""
                assigns.append(AssignSite(lhs_ids, lhs_text, norm_ws(rhs), toks[k0].line, t.line, kind, blocks_str()))
            elif not in_rhs:
                # declaration without initialiser
                st = toks[stmt_start:i]
                if st and st[0].kind == "id" and (st[0].text in _DECL_TYPES or st[0].text.endswith(("_t", "_e"))
                                                  or (len(st) > 2 and st[1].text == "::")):
                    for nm in _decl_names(st):
                        decls.setdefault(nm, st[0].line)
            in_rhs = False
            lhs_info = None
            stmt_start = i + 1
        elif (x in ASSIGN_OPS and not in_rhs and paren == 0 and brack == 0 and brace == 0):
            k = i - 1
            ids, k0 = _lvalue_back(toks, k, stmt_start)
            if ids:
                head = [tt.text for tt in toks[stmt_start:k0]]
                if any(h in ("parameter", "localparam", "genvar", "for", "typedef") for h in head):
                    kind = None
                elif "assign" in head:
                    kind = "assign"
                elif any(h in _DECL_TYPES or h.endswith(("_t", "_e")) for h in head):
                    kind = "decl_init"
                else:
                    kind = "procedural"
                if kind:
                    lhs_text = cl[toks[k0].pos:toks[k].pos + len(toks[k].text)]
                    lhs_info = (ids, norm_ws(lhs_text), k0, kind, i + 1)
                    if kind == "decl_init":
                        for nm in ids:
                            decls.setdefault(nm, toks[k0].line)
            in_rhs = True
        i += 1
    return assigns, decls, instances


def _decl_names(st):
    """Names declared in a token list like: logic [3:0] a, b [2];"""
    names = []
    depth = 0
    prev_id = None
    for tt in st:
        if tt.text in ("[", "(", "{"):
            depth += 1
        elif tt.text in ("]", ")", "}"):
            depth -= 1
        elif depth == 0 and tt.text == ",":
            if prev_id:
                names.append(prev_id)
            prev_id = None
        elif depth == 0 and tt.kind == "id" and tt.text not in SV_KEYWORDS:
            prev_id = tt.text
    if prev_id:
        names.append(prev_id)
    # first identifier may be a type name (e.g. pmp_cfg_t x)
    return [nm for nm in names if not nm.endswith(("_t", "_e"))]


def _lvalue_back(toks, k, lo):
    """Walk back from token k over an lvalue. Returns (base_ids, first_index)."""
    if k < lo:
        return [], k + 1
    t = toks[k]
    if t.text == "}":
        d, j = 0, k
        while j >= lo:
            if toks[j].text == "}":
                d += 1
            elif toks[j].text in ("{", "'{"):
                d -= 1
                if d == 0:
                    break
            j -= 1
        ids = []
        dd = 0
        for q in range(j + 1, k):
            tt = toks[q]
            if tt.text == "[":
                dd += 1
            elif tt.text == "]":
                dd -= 1
            elif dd == 0 and tt.kind == "id" and tt.text not in SV_KEYWORDS and toks[q - 1].text != ".":
                ids.append(tt.text)
        return ids, j
    j = k
    base = None
    while j >= lo:
        tt = toks[j]
        if tt.text == "]":
            d = 0
            while j >= lo:
                if toks[j].text == "]":
                    d += 1
                elif toks[j].text == "[":
                    d -= 1
                    if d == 0:
                        break
                j -= 1
            j -= 1
            continue
        if tt.kind == "id" and tt.text not in SV_KEYWORDS:
            base = tt.text
            if j - 1 >= lo and toks[j - 1].text == ".":
                j -= 2
                continue
            return [base], j
        break
    return [], k + 1


class Design:
    """All modules defined in a list of analyzed files."""

    def __init__(self, files, defines=()):
        self.files = [f for f in files if f.endswith(".sv")]
        self.modules = {}
        raw = {}
        for f in self.files:
            raw[f] = clean(paths.read_text(f), defines)
        self._clean = raw
        self.pkg_env = {}
        for cl in raw.values():
            self.pkg_env.update(package_env(cl))
        names = set()
        for f, cl in raw.items():
            for m in re.finditer(r"^\s*module\s+(\w+)", cl, re.M):
                names.add(m.group(1))
        for f, cl in raw.items():
            starts = line_starts(cl)
            for m in re.finditer(r"^\s*module\s+(\w+)", cl, re.M):
                name = m.group(1)
                ports, hdr_end = _header_ports(cl, starts, m.end())
                endm = re.compile(r"\bendmodule\b").search(cl, hdr_end)
                b1 = endm.start() if endm else len(cl)
                assigns, decls, insts = _scan_body(cl, starts, hdr_end, b1, names - {name})
                self.modules[name] = RtlModule(name, f, ports, decls, insts, assigns, hdr_end, b1,
                                               header_params(cl, m.end()))

    def hierarchy(self, top):
        seen = set()
        stack = [top]
        while stack:
            m = stack.pop()
            if m in seen or m not in self.modules:
                continue
            seen.add(m)
            for inst in self.modules[m].instances:
                stack.append(inst.module)
        return seen

    def body_tokens(self, module):
        mod = self.modules[module]
        cl = self._clean[mod.file]
        return tokenize(cl[mod.body_start:mod.body_end], base_pos=mod.body_start,
                        base_line=line_of(line_starts(cl), mod.body_start))

    def elaborate(self, top, overrides=None):
        """Elaboration status of every line under `top` (see elab.py)."""
        return Elaboration(self, top, overrides)

    def files_of(self, top):
        return sorted({self.modules[m].file for m in self.hierarchy(top) if m in self.modules})

    def scope_class(self, module, name):
        mod = self.modules[module]
        if name in mod.ports:
            return "port_" + mod.ports[name].direction
        if name in mod.decls:
            return "internal"
        return None

    def direct_sites(self, module, signal, elab=None, nodes=None):
        """Sites in `module` that drive `signal` (no recursion).

        With `elab` (an Elaboration), each site gets 'elab' = live/dead/unknown,
        evaluated over the instance contexts `nodes` (default: every elaborated
        instance of `module`).
        """
        out = self._direct_sites(module, signal)
        if elab is not None:
            if nodes is None:
                nodes = elab.nodes_of(module)
            for s in out:
                s["elab"] = status_in(nodes, s["lines"])
        return out

    def _direct_sites(self, module, signal):
        mod = self.modules[module]
        out = []
        for a in mod.assigns:
            if signal in a.lhs:
                out.append({"file": mod.file, "module": module, "signal": signal,
                            "lines": list(range(a.line_start, a.line_end + 1)),
                            "kind": a.kind, "blocks": a.blocks, "rhs": a.rhs_text})
        for inst in mod.instances:
            sub = self.modules.get(inst.module)
            for port, (expr, l0, l1) in inst.conns.items():
                if sub is None:
                    # black-boxed or undefined module: assume the lowRISC naming
                    # convention (outputs end in _o); the site kind marks the guess
                    if not port.endswith("_o"):
                        continue
                    kind = "blackbox_output"
                else:
                    p = sub.ports.get(port)
                    if p is None or p.direction != "output":
                        continue
                    kind = "instance_output"
                ids = [r for r in re.findall(r"[A-Za-z_]\w*", re.sub(r"\[[^\]]*\]", "", expr))
                       if r not in SV_KEYWORDS]
                if signal in ids:
                    out.append({"file": mod.file, "module": module, "signal": signal,
                                "lines": list(range(l0, l1 + 1)), "kind": kind,
                                "blocks": "", "rhs": f"{inst.name}.{port}",
                                "instance": inst.name, "sub_module": inst.module, "sub_port": port})
        return out

    def driver_closure(self, module, signal, max_depth=10, elab=None):
        """Direct sites plus sites reached by following pure aliases.

        Followed edges:
          * a driver whose RHS is a single identifier (optionally with a
            constant select or .field) -> that identifier in the same module,
            unless it is an input port of the module (boundary, not followed);
          * an instance output connection -> the driver sites of that output
            port inside the sub-module (recursively).
        Returns (sites, followed) where followed lists (module, signal, via).

        With `elab`, every site gets 'elab' (live/dead/unknown) for the
        instance contexts it is reached through; edges are not followed out
        of dead sites, and an instance output is followed into the
        parameter context of that very instance.
        """
        sites, followed = [], []
        seen = set()

        def visit(mod, sig, depth, via, nodes):
            key = (mod, sig, None if nodes is None else tuple(sorted(id(n) for n in nodes)))
            if key in seen or depth > max_depth or mod not in self.modules:
                return
            seen.add(key)
            if via:
                followed.append({"module": mod, "signal": sig, "via": via})
            for s in self.direct_sites(mod, sig, elab, nodes):
                s = dict(s)
                s["depth"] = depth
                sites.append(s)
                if elab is not None and s["elab"] == DEAD:
                    continue
                if s["kind"] == "instance_output":
                    sub_nodes = None
                    if elab is not None:
                        sub_nodes = []
                        for nd in nodes:
                            if nd.site_status(s["lines"]) != DEAD:
                                for ch in nd.children.get(s["instance"], []):
                                    if ch not in sub_nodes:
                                        sub_nodes.append(ch)
                    visit(s["sub_module"], s["sub_port"], depth + 1, f"{mod}.{s['instance']}.{s['sub_port']}",
                          sub_nodes)
                    continue
                if s["kind"] == "blackbox_output":
                    continue
                rhs = s["rhs"].strip()
                while rhs.startswith("(") and rhs.endswith(")") and find_matching(rhs, 0) == len(rhs) - 1:
                    rhs = rhs[1:-1].strip()
                ma = re.fullmatch(r"([A-Za-z_]\w*)\s*((?:\[[^\]]*\]|\.\s*\w+)\s*)*", rhs)
                if ma and ma.group(1) not in SV_KEYWORDS:
                    tgt = ma.group(1)
                    sc = self.scope_class(mod, tgt)
                    if sc in ("internal", "port_output"):
                        visit(mod, tgt, depth + 1, f"alias {sig} <- {tgt}", nodes)

        visit(module, signal, 0, "", None if elab is None else elab.nodes_of(module))
        return sites, followed


def lines_by_file(sites):
    out = {}
    for s in sites:
        out.setdefault(s["file"], set()).update(s["lines"])
    return {f: sorted(v) for f, v in sorted(out.items())}
