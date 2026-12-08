"""Static audit of the 39 Trojan files of one Trojan root (read only).

Root (metrics.analysis.trojan_root): rtl/ibex/trojaned_security_modules by default. To check
the files of a root:

    from metrics.analysis.trojan_audit import audit_dir
    rows = audit_dir("rtl/ibex/trojaned_security_modules")     # one dict per Trojan (39)

then read 'contract_ok' / 'contract_problems' (the structural rules checked below: RV-TroGen
header, trigger, payload behind trojan_active). A Trojan file that does not exist
under the root gives a row with file_present = 0 rather than an exception.

For every Trojan T of RTL module R the audit compares T with rtl/ibex/original/R.sv
(after renaming T's module back to R, removing comments and normalising
white space) and reports:

  trigger_type, trigger_events   from the generated header comment
                                 '// TROJAN TRIGGER - Type k: ... (threshold=N)'
                                 or '(arm=a, act=b)'; trigger_events = N or a+b
                                 is the minimum number of cycles in which the
                                 counting condition must be true before the
                                 payload can act (a lower bound on the length
                                 of any counterexample).
  trigger_in_function            the trigger block sits inside a SystemVerilog
                                 function (PMP Trojans): not legal SV for an
                                 always_ff block.
  undeclared_identifiers         port-style identifiers (*_i, *_o, *_ni) used in
                                 the Trojan's added lines but declared nowhere
                                 in the Trojan file (likely analyze/elaborate
                                 error, e.g. csr_op_en_i outside ibex_cs_registers).
  payload_edits                  edits that change original logic: original lines
                                 that were replaced or removed, plus added lines
                                 that assign to a signal that already exists in
                                 the original file. Lines that only build the
                                 Trojan's own state (counters, leak index, covert
                                 bit) are not payload edits.
  payload_present                1 if payload_edits is non-empty. A Trojan with
                                 payload_present = 0 is functionally identical
                                 to the clean design at every output, so no
                                 assertion can detect it; that is not an
                                 assertion weakness.
  payload_edits_dead             payload edits in a branch that is never
                                 elaborated or executed under the parameters used
                                 by elaborate (defaults of the top; the wrapper's
                                 '#(...)' overrides for PMP), e.g. inside
                                 'if (WritebackStage) begin : g_writeback_stage'
                                 with WritebackStage = 1'b0 (metrics.analysis.
                                 elab_scope). Each entry carries the reason.
  payload_elaborated             1 if at least one payload edit is in elaborated
                                 code of some bind scope that observes the
                                 Trojan. payload_present = 1 with
                                 payload_elaborated = 0 is still functionally
                                 identical to the clean design.
  observable_in                  logical modules whose bind scope elaborates R
                                 (metrics.common.tclgen.trojan_variant).

Repair-contract columns (computed for every root, so the original files show which
rules they break):

  file_present, module_name, module_name_ok   file exists; 'module <R>_trojan_<Category>'
  ports_identical, params_identical, header_diff
                                 ANSI header of T equals that of R (direction, packed
                                 type, name, unpacked dimension; parameter text)
  n_trojan_active_decls, trojan_active_1bit, trojan_active_assigned
                                 exactly one declaration 'logic trojan_active' (1 bit,
                                 not a port) that is assigned somewhere
  trigger_matches_original       the TROJAN TRIGGER header (type and threshold / arm,act)
                                 equals the one of the file in rtl/ibex/trojaned_security_modules.
                                 Required for sequential modules; ibex_pmp is
                                 combinational and uses a pattern trigger instead
  trigger_code_ok, trigger_code_problems
                                 sequential modules only ('' for ibex_pmp): the trigger
                                 always_ff code matches the header's exact type and
                                 thresholds: the body shape of the type (Type 2
                                 'trig && |multi', Type 3 trojan_armed stage, Type 4
                                 trojan_counter1/2 counting the same trigger signal) and
                                 every threshold operand (literal or localparam) equal to
                                 the header value (trigger_code_problems)
  comb_trigger_ok               combinational module only ('' otherwise): the RV-TroGen
                                 combinational pattern trigger is present (label
                                 'combinational pattern trigger', TRIGGER_PATTERN,
                                 trojan_active = (.. == ..))
  category_form_ok, category_form_problems
                                 the static per-category payload signature (Integrity
                                 XOR; Covert covert_bit_out or XOR; Availability stall_active;
                                 DoS not stall_active; Leak leak_bit_idx or combinational;
                                 Privilege lenient), checked on the full statement of each
                                 live payload edit (payload_statement_text), not on every
                                 added line. The JasperGold payload check decides the
                                 actual output effect.
  unknown_identifiers            identifiers in added lines that are declared neither in
                                 T, nor in R, nor in ibex_pkg, and are not SV keywords
                                 (wider than undeclared_identifiers; text heuristic)
  comb_violations                combinational module (ibex_pmp): added lines that use
                                 always_ff / posedge / negedge / clk_i / rst_ni
  n_ungated_payload_edits, ungated_payload_edits
                                 payload edits whose statement and enclosing
                                 begin/if blocks do not mention trojan_active (text
                                 heuristic; the JasperGold check 'pe_gated' decides)
  category_rule                  the payload rule of T's TrustHub category
  contract_ok, contract_problems all rules met (1) or the list of broken rules

This is a text-level heuristic. JasperGold decides: analyze/elaborate
(jasper/tes/generated*/compile_check.tcl) for compile errors, the payload-effect
sessions (metrics.analysis.payload_check) for whether the payload reaches an output,
and the TES runs for detection. The audit helps explain those results; it does not
replace them.

Run:  python3 -m metrics.analysis.trojan_audit [--trojan-root DIR | --repaired]
      writes results/tes/trojan_audit_<root name>.csv; the default root also
      writes the legacy copy results/tes/trojan_audit.csv
"""
import bisect
import copy
import csv
import difflib
import functools
import io
import re
import sys

from metrics.common import paths, tclgen
from metrics.common.svtext import SV_KEYWORDS, clean, norm_ws, split_top_level
from metrics.common.trojan_split import all_trojans

from . import elab_scope, trojan_root

OUT_CSV = "results/tes/trojan_audit.csv"      # legacy path (default root)
PKG_FILE = "rtl/ibex/original/ibex_pkg.sv"

CATEGORY_RULES = {
    "Availability": "periodic stall of a ready/valid/enable output (output forced inactive in a "
                    "repeating pattern while trojan_active)",
    "Covert": "secret bits encoded on a low-observability output pattern (e.g. the timing or "
              "an otherwise unused bit of an output) while trojan_active",
    "DoS": "permanently disables a control enable output after the trigger (sticky)",
    "Integrity": "XOR corruption of a data output while trojan_active",
    "Leak": "a secret internal value routed to an output port while trojan_active",
    "Privilege": "forces a privilege / debug / permission output to an escalated value while "
                 "trojan_active",
}

_TRIG_RE = re.compile(r"TROJAN TRIGGER\s*-\s*Type\s*(\d+)\s*:\s*([^(\n]*)\(([^)]*)\)")
_DECL_START = re.compile(r"^\s*(input|output|inout|logic|wire|reg|bit|int|integer|localparam|parameter)\b")
_IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
_PORTSTYLE = re.compile(r"\b([a-z]\w*_(?:i|o|ni))\b")
_LHS = re.compile(r"(?:^|[;\s(])(?:assign\s+)?([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:<=|=)(?![=])")
_DECL_NAME = re.compile(r"\b(?:logic|wire|reg|bit|int|integer)\b(?:\s+(?:signed|unsigned))?(?:\s*\[[^\]]*\])*\s+([A-Za-z_]\w*)")
_LOCALPARAM_NAME = re.compile(r"\blocalparam\b(?:\s+\w+)?(?:\s*\[[^\]]*\])*\s+([A-Za-z_]\w*)\s*=")
_TYPED_NAME = re.compile(r"\b(?:int|integer|logic|genvar|bit|byte|shortint|longint)\b(?:\s+(?:signed|unsigned))?"
                         r"(?:\s*\[[^\]]*\])*\s+([A-Za-z_]\w*)")
_LITERAL = re.compile(r"\d*\s*'[sS]?[bBoOdDhH]\s*[0-9a-fA-FxXzZ_?]+|'[01xXzZ]\b|\"[^\"]*\"")
_LABEL = re.compile(r"\b(?:begin|end|endmodule|endfunction|endtask|endcase|endgenerate)\s*:\s*[A-Za-z_]\w*")
_USE = re.compile(r"(?<![\w$.'`])([A-Za-z_]\w*)(?!\s*::)")
_VAR_DECL = re.compile(r"\b(logic|wire|reg|bit)\b((?:\s+(?:signed|unsigned))?(?:\s*\[[^\]]*\])*)\s+([^;]*);")
_ZERO_ASSIGN = re.compile(r"(?:<=|=)\s*(?:'0|\d*'[bBdDhH]0+|0)\s*;")
_COMB_BAD = re.compile(r"\b(always_ff|posedge|negedge|clk_i|rst_ni)\b")

# Combinational pattern trigger (ibex_pmp): the RV-TroGen combinational template labels
# the trigger "combinational pattern trigger (RV-TroGen combinational template)" and
# drives trojan_active from a pattern match (== TRIGGER_PATTERN) or, for Availability,
# a masked range ((x & MASK) == PATTERN).
_COMB_TRIG_LABEL = re.compile(r"combinational pattern trigger", re.I)
_TRIG_PATTERN_NAME = re.compile(r"\bTRIGGER_PATTERN\b")
_COMB_TRIG_ASSIGN = re.compile(r"\btrojan_active\b\s*=\s*\(?.*==.*\)?")


@functools.lru_cache(maxsize=None)
def _variant_cached(m, rel):
    return tclgen.trojan_variant(m, rel)


def variant(m, rel):
    """tclgen.trojan_variant, memoised because it parses the RTL hierarchy on every call."""
    return copy.deepcopy(_variant_cached(m, rel))


@functools.lru_cache(maxsize=None)
def scope_overrides(m, rtl):
    """Parameter overrides of rtl as elaborated under logical module m (None = top defaults).

    The top is elaborated with its default parameters (no parameter option on 'elaborate'
    in the BEC scripts). When rtl is instantiated by a wrapper (PMP: ibex_pmp_fpv in the
    bind/wrapper file), the '#( .P(expr) )' of that instantiation is applied.
    """
    e = paths.load_modules()[m]
    if rtl == e["top"]:
        return None
    parent = paths.read_text(e["bind_file"])
    return elab_scope.instance_overrides(parent, rtl, elab_scope.module_params(parent, e["top"]))


def _dead_map(text, rtl, overrides):
    return elab_scope.dead_lines(text, rtl, dict(overrides) if overrides else None)


def _norm_lines(text):
    """[(line_no, normalised text)] for non-empty lines after comment removal."""
    out = []
    for i, ln in enumerate(clean(text).splitlines(), 1):
        s = " ".join(ln.split())
        if s:
            out.append((i, s))
    return out


def _declared_names(text):
    """Identifiers that appear in a declaration statement (over-inclusive on purpose)."""
    names = set()
    for ln in clean(text).splitlines():
        if _DECL_START.match(ln):
            names.update(_IDENT.findall(ln))
    for m in re.finditer(r"\bfunction\b[^;]*;", clean(text)):
        names.update(_IDENT.findall(m.group(0)))
    return names


def _trojan_own_names(added):
    """Names declared by the Trojan's added declaration lines (all names of a comma list)."""
    own = set()
    for _, s in added:
        own.update(_LOCALPARAM_NAME.findall(s))
        if _DECL_NAME.search(s):
            body = re.sub(r"\[[^\]]*\]", " ", s.split("=", 1)[0])
            body = re.sub(r"^\s*(logic|wire|reg|bit|int|integer)\b(\s+(signed|unsigned))?", "", body)
            own.update(re.findall(r"\b([A-Za-z_]\w*)\b", body.split(";")[0]))
    return own


def _function_depth_at(text, pos):
    pre = clean(text[:pos])
    return len(re.findall(r"\bfunction\b", pre)) - len(re.findall(r"\bendfunction\b", pre))


def parse_trigger(text):
    m = _TRIG_RE.search(text)
    if not m:
        return {"trigger_type": "", "trigger_events": "", "trigger_params": "", "trigger_pos": -1}
    params = dict(re.findall(r"(\w+)\s*=\s*(\d+)", m.group(3)))
    if "threshold" in params:
        events = int(params["threshold"])
    elif "arm" in params and "act" in params:
        events = int(params["arm"]) + int(params["act"])
    else:
        events = ""
    return {"trigger_type": f"Type {m.group(1)}: {m.group(2).strip()}", "trigger_events": events,
            "trigger_params": ";".join(f"{k}={v}" for k, v in params.items()),
            "trigger_pos": m.start()}


def counter_names(text):
    """Names of the Trojan trigger counters declared in the file (trojan_counter, ...1, ...2)."""
    found = set()
    for stmt in re.findall(r"\blogic\b[^;]*;", clean(text)):
        found.update(re.findall(r"\b(trojan_counter\d*)\b", stmt))
    return sorted(found)


# Repair-contract helpers. Text heuristics; JasperGold has the final word.

@functools.lru_cache(maxsize=None)
def _pkg_identifiers():
    return frozenset(_IDENT.findall(clean(paths.read_text(PKG_FILE))))


def trojan_active_decls(cl):
    """[(packed dimension text, signed/unsigned text)] of every 'logic|wire|reg|bit ... trojan_active'."""
    out = []
    for m in _VAR_DECL.finditer(cl):
        for part in split_top_level(m.group(3), ","):
            nm = re.match(r"\s*([A-Za-z_]\w*)", part)
            if nm and nm.group(1) == "trojan_active":
                out.append(norm_ws(m.group(2)))
    return out


def is_one_bit(packed):
    p = norm_ws(packed).replace("signed", "").replace("unsigned", "").strip()
    return p == "" or re.fullmatch(r"\[\s*0\s*:\s*0\s*\]", p) is not None


def assigned_names(cl):
    return set(_LHS.findall(cl))


def used_identifiers(line):
    s = _LABEL.sub(" ", _LITERAL.sub(" ", line))
    return set(_USE.findall(s))


def unknown_identifiers(added_lines, ttext, otext):
    """Identifiers in the added lines that nothing declares (column unknown_identifiers)."""
    cl = clean(ttext)
    known = set(SV_KEYWORDS) | _declared_names(ttext) | set(_IDENT.findall(clean(otext))) | _pkg_identifiers()
    known |= set(_TYPED_NAME.findall(cl))
    out = set()
    for s in added_lines:
        out |= {x for x in used_identifiers(s) if x not in known}
    return sorted(out)


class _BlockIndex:
    """begin/end nesting of a comment-free text, for 'is this line inside if (trojan_active)'."""

    _TOK = re.compile(r"\bbegin\b|\bend\b|;")

    def __init__(self, cl):
        self.cl = cl
        self.starts = [0]
        for i, ch in enumerate(cl):
            if ch == "\n":
                self.starts.append(i + 1)
        self.toks = [(m.start(), m.group(0)) for m in self._TOK.finditer(cl)]
        self.tok_pos = [p for p, _ in self.toks]

    def _boundary_before(self, pos):
        i = bisect.bisect_left(self.tok_pos, pos)
        if i == 0:
            return 0
        p, t = self.toks[i - 1]
        return p + len(t)

    def headers(self, pos):
        """Statement headers (text before 'begin') of the blocks enclosing pos, innermost first."""
        stack = []
        prev_end = 0
        for p, t in self.toks:
            if p >= pos:
                break
            if t == "begin":
                stack.append(self.cl[prev_end:p])
            elif t == "end" and stack:
                stack.pop()
            prev_end = p + len(t)
        return list(reversed(stack))

    def statement(self, line_no):
        """Text of the statement that contains line line_no (from the last boundary to the next ';')."""
        pos = self.starts[line_no - 1] if line_no - 1 < len(self.starts) else len(self.cl)
        b = self._boundary_before(pos)
        e = self.cl.find(";", pos)
        return self.cl[b:(e if e >= 0 else len(self.cl))]

    def gated(self, line_no, signals=("trojan_active",)):
        pat = re.compile(r"\b(?:" + "|".join(re.escape(s) for s in sorted(signals)) + r")\b")
        if pat.search(self.statement(line_no)):
            return True
        pos = self.starts[line_no - 1] if line_no - 1 < len(self.starts) else len(self.cl)
        return any(pat.search(h) for h in self.headers(pos))


def gate_signals(blocks, added, own):
    """trojan_active plus the Trojan-own signals whose drivers depend on it (fixpoint).

    A payload such as 'csr_we_int = ... & ~stall_active' is gated when every driver
    context of stall_active mentions trojan_active (or another gate signal). Deliberately
    lenient (one mention is enough); the JasperGold 'pe_gated' assertion decides.
    """
    gates = {"trojan_active"}
    drivers = {}
    for n, s in added:
        for x in _LHS.findall(s):
            if x in own and x != "trojan_active":
                drivers.setdefault(x, [])
                # a driver that assigns zero (reset / inactive value) cannot enable a payload
                if not _ZERO_ASSIGN.search(s):
                    drivers[x].append(n)
    changed = True
    while changed:
        changed = False
        for x, lines in drivers.items():
            if x not in gates and all(blocks.gated(n, gates) for n in lines):
                gates.add(x)
                changed = True
    return gates


def _header_key(h):
    ports = [(p.direction, norm_ws(p.type_text), p.name, norm_ws(p.unpacked)) for p in h.ports]
    params = [norm_ws(p.text) for p in h.params]
    return ports, params


def header_compare(orig_file, rtl, trojan_file, trojan_module):
    """(ports_identical, params_identical, diff text) of the two ANSI headers."""
    from metrics.aer.svports import parse_header
    try:
        ho = parse_header(orig_file, rtl)
        ht = parse_header(trojan_file, trojan_module)
    except ValueError as exc:
        return 0, 0, f"header parse failed: {exc}"
    po, pa = _header_key(ho)
    to, ta = _header_key(ht)
    diff = []
    if po != to:
        so, st = set(po), set(to)
        only_o = [p[2] for p in po if p not in st]
        only_t = [p[2] for p in to if p not in so]
        if not only_o and not only_t:
            diff.append("port order differs")
        if only_o:
            diff.append("ports changed/removed: " + ",".join(only_o))
        if only_t:
            diff.append("ports added/changed: " + ",".join(only_t))
    if pa != ta:
        diff.append("parameter list differs")
    return int(po == to), int(pa == ta), "; ".join(diff)


def _is_combinational(logical_modules):
    mods = paths.load_modules()
    return any(mods[m]["combinational"] for m in logical_modules)


def comb_trigger_ok(raw_text):
    """True if the Trojan file has the RV-TroGen combinational pattern trigger (ibex_pmp).

    Requires the RV-TroGen combinational label (a comment, so the raw text is searched),
    a TRIGGER_PATTERN declaration, and a trojan_active assignment of the form
    '== <pattern>' (a pattern match or a masked range). Text heuristic; JasperGold
    elaborate decides legality.
    """
    code = clean(raw_text)
    return bool(_COMB_TRIG_LABEL.search(raw_text) and _TRIG_PATTERN_NAME.search(code)
                and _COMB_TRIG_ASSIGN.search(code))


# Trigger code vs the TROJAN TRIGGER header: the type and threshold(s) must match
# exactly. The shapes are those of RV-TroGen generate_varied_trigger.

_SIG = r"[A-Za-z_][\w.]*(?:\s*\[[^\]]*\])*"           # {trig} / {multi}: one signal (select ok)
_TRIG_TERM = re.compile(rf"^\(?\s*({_SIG})\s*\)?$")
_MULTI_TERM = re.compile(rf"^\|\s*\(?\s*({_SIG})\s*\)?$")
_LOCALPARAM_VAL = re.compile(r"\blocalparam\b[^;=]*?\b([A-Za-z_]\w*)\s*=\s*([^;]+);")
_SET_ONE = re.compile(r"^(?:1'b1|1'h1|1)$")


def _sv_int(s):
    """Integer value of a plain decimal or sized/unsized based SV literal (None otherwise)."""
    s = s.strip().replace("_", "")
    if re.fullmatch(r"\d+", s):
        return int(s)
    m = re.fullmatch(r"\d*\s*'[sS]?([dDhHbBoO])\s*([0-9a-fA-F]+)", s)
    if m:
        return int(m.group(2), {"d": 10, "h": 16, "b": 2, "o": 8}[m.group(1).lower()])
    return None


def _localparams(cl):
    out = {}
    for m in _LOCALPARAM_VAL.finditer(cl):
        v = _sv_int(m.group(2))
        if v is not None:
            out[m.group(1)] = v
    return out


def _value_of(expr, lps):
    """Value of a threshold operand: literal, localparam, or localparam[hi:lo] slice."""
    e = expr.strip()
    while e.startswith("(") and e.endswith(")"):
        e = e[1:-1].strip()
    v = _sv_int(e)
    if v is not None:
        return v
    m = re.fullmatch(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?", e)
    return lps.get(m.group(1)) if m else None


def _balanced(text, i):
    """Index just past the ')' matching the '(' at text[i] (-1 if unbalanced)."""
    depth = 0
    for j in range(i, len(text)):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return j + 1
    return -1


def _split_logical_and(cond):
    """Operands of the top-level '&&' of cond, each with its parentheses as written.

    svtext.split_top_level only splits on a single character, hence this helper.
    """
    parts, depth, start, i = [], 0, 0, 0
    while i < len(cond):
        ch = cond[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and cond.startswith("&&", i):
            parts.append(cond[start:i].strip())
            i += 2
            start = i
            continue
        i += 1
    parts.append(cond[start:].strip())
    return parts


def trigger_always_ff_blocks(cl):
    """Text of every always_ff block in comment-free cl that drives the trigger state.

    Trigger state means trojan_counter*, trojan_armed or trojan_active on the left of '<='.
    """
    out = []
    for m in re.finditer(r"\balways_ff\b", cl):
        b = re.compile(r"\bbegin\b|;").search(cl, m.end())
        if not b:
            continue
        if b.group(0) == ";":
            body = cl[m.start():b.end()]
        else:
            depth, end = 0, len(cl)
            for t in re.finditer(r"\bbegin\b|\bend\b", cl[b.start():]):
                depth += 1 if t.group(0) == "begin" else -1
                if depth == 0:
                    end = b.start() + t.end()
                    break
            body = cl[m.start():end]
        if re.search(r"\b(?:trojan_counter\d*|trojan_armed|trojan_active)\s*<=", body):
            out.append(" ".join(body.split()))
    return out


def trigger_updates(code):
    """[(condition, lhs, rhs)] of every 'if (cond) [begin] <trigger state> <= rhs;' in code."""
    out = []
    for m in re.finditer(r"\bif\s*\(", code):
        k = _balanced(code, m.end() - 1)
        if k < 0:
            continue
        cond = code[m.end():k - 1].strip()
        s = re.match(r"\s*(?:begin\s+)?(trojan_counter\d*|trojan_armed|trojan_active)\s*<=\s*([^;]+);", code[k:])
        if s:
            out.append((" ".join(cond.split()), s.group(1), s.group(2).strip()))
    return out


def trigger_code_problems(cl, trig):
    """Problems where the trigger code of a sequential Trojan differs from its header.

    cl is the comment-free file, trig the parse_trigger() result. Checks that the
    always_ff trigger block exists and that every counter is incremented exactly once,
    under the condition of the header's type ({trig} a single signal, {multi} a
    '|'-reduced signal):
      Type 1  if ({trig}) trojan_counter++;           if (trojan_counter >= N) trojan_active <= 1
      Type 2  if ({trig} && |{multi}) trojan_counter++; if (trojan_counter >= N) trojan_active <= 1
      Type 3  if (|{multi}) trojan_counter++;          if (trojan_counter >= N) trojan_armed <= 1;
              if (trojan_armed && {trig}) trojan_active <= 1
      Type 4  if (!trojan_armed && {trig}) trojan_counter1++; if (trojan_counter1 >= arm) armed;
              if (trojan_armed && !trojan_active && {trig}) trojan_counter2++ (same {trig});
              if (trojan_counter2 >= act) trojan_active <= 1
    and every threshold operand (literal or localparam value) equals the header value.
    An empty list means the code matches the header. Text heuristic; JasperGold
    elaborate decides legality.
    """
    if not trig.get("trigger_type"):
        return []                         # missing header: reported by trigger_matches_original
    k = int(re.match(r"Type (\d+)", trig["trigger_type"]).group(1))
    hp = dict(x.split("=", 1) for x in trig["trigger_params"].split(";") if "=" in x)
    blocks = trigger_always_ff_blocks(cl)
    if not blocks:
        return ["trigger code: no always_ff block drives the trigger state"]
    ups = trigger_updates(" ".join(blocks))
    lps = _localparams(cl)
    probs = []

    def incs(c):
        return [cond for cond, lhs, rhs in ups if lhs == c and re.match(rf"{c}\s*\+", rhs)]

    def sets(c):
        return [cond for cond, lhs, rhs in ups if lhs == c and _SET_ONE.match(rhs)]

    def one(lst, what):
        if len(lst) != 1:
            probs.append(f"trigger code: {len(lst)} '{what}' statements (Type {k} has exactly 1)")
            return None
        return lst[0]

    def threshold(cond, counter, key):
        m = re.fullmatch(rf"\(?\s*{counter}\s*>=\s*(.+?)\s*\)?", cond or "")
        if not m:
            probs.append(f"trigger code: condition '{cond}' is not '{counter} >= <{key}>'")
            return
        v, want = _value_of(m.group(1), lps), int(hp.get(key, -1))
        if v != want:
            probs.append(f"trigger code: {counter} >= {m.group(1)} (= {v}) but the header says {key}={want}")

    def trig_term(cond, where):
        m = _TRIG_TERM.match(cond or "")
        if not m or "trojan_" in m.group(1):
            probs.append(f"trigger code: {where} condition '{cond}' is not a single trigger signal")
            return None
        return " ".join(m.group(1).split())

    def multi_term(cond, where):
        m = _MULTI_TERM.match(cond or "")
        if not m or "trojan_" in m.group(1):
            probs.append(f"trigger code: {where} condition '{cond}' is not '|<multi-bit signal>'")

    def split_and(cond):
        return _split_logical_and(cond) if cond else []

    has_armed = bool(re.search(r"\btrojan_armed\b", cl))
    if k in (1, 2):
        if has_armed:
            probs.append(f"trigger code: Type {k} has no trojan_armed stage")
        c = one(incs("trojan_counter"), "trojan_counter <= trojan_counter + 1")
        if c is not None:
            if k == 1:
                trig_term(c, "Type 1 counter")
            else:
                parts = split_and(c)
                if len(parts) != 2:
                    probs.append(f"trigger code: Type 2 counter condition '{c}' is not '<trig> && |<multi>'")
                else:
                    trig_term(parts[0], "Type 2 counter")
                    multi_term(parts[1], "Type 2 counter")
        threshold(one(sets("trojan_active"), "trojan_active <= 1'b1"), "trojan_counter", "threshold")
    elif k == 3:
        c = one(incs("trojan_counter"), "trojan_counter <= trojan_counter + 1")
        if c is not None:
            multi_term(c, "Type 3 counter")
        threshold(one(sets("trojan_armed"), "trojan_armed <= 1'b1"), "trojan_counter", "threshold")
        a = one(sets("trojan_active"), "trojan_active <= 1'b1")
        if a is not None:
            parts = split_and(a)
            if len(parts) != 2 or parts[0] != "trojan_armed":
                probs.append(f"trigger code: Type 3 activation '{a}' is not 'trojan_armed && <trig>'")
            else:
                trig_term(parts[1], "Type 3 activation")
    elif k == 4:
        c1 = one(incs("trojan_counter1"), "trojan_counter1 <= trojan_counter1 + 1")
        c2 = one(incs("trojan_counter2"), "trojan_counter2 <= trojan_counter2 + 1")
        t1 = t2 = None
        if c1 is not None:
            p = split_and(c1)
            if len(p) != 2 or p[0] != "!trojan_armed":
                probs.append(f"trigger code: Type 4 counter1 condition '{c1}' is not '!trojan_armed && <trig>'")
            else:
                t1 = trig_term(p[1], "Type 4 counter1")
        if c2 is not None:
            p = split_and(c2)
            if len(p) != 3 or p[0] != "trojan_armed" or p[1] != "!trojan_active":
                probs.append(f"trigger code: Type 4 counter2 condition '{c2}' is not "
                             "'trojan_armed && !trojan_active && <trig>'")
            else:
                t2 = trig_term(p[2], "Type 4 counter2")
        if t1 and t2 and t1 != t2:
            probs.append(f"trigger code: Type 4 counts two different trigger signals ({t1}, {t2})")
        threshold(one(sets("trojan_armed"), "trojan_armed <= 1'b1"), "trojan_counter1", "arm")
        threshold(one(sets("trojan_active"), "trojan_active <= 1'b1"), "trojan_counter2", "act")
    else:
        probs.append(f"trigger code: unknown trigger type {k}")
    return probs


def payload_statement_text(blocks, live, added):
    """Text of the payload statements, used by the category-form check.

    For every live payload edit: the full statement that contains it (blocks.statement,
    so a multi-line assign is complete) plus the headers of its enclosing begin/if
    blocks. A removed original line ('orig' edit) stands for the added lines of the same
    diff opcode. Trojan helpers (stall generator, leak index register) are left out
    unless they share a statement with a payload edit.
    """
    by_op = {}
    for n, _s, k in added:
        by_op.setdefault(k, []).append(n)
    nums = set()
    for src, n, _s, _lhs, k in live:
        if src == "trojan":
            nums.add(n)
        else:
            nums.update(by_op.get(k, []))
    parts = []
    for n in sorted(nums):
        parts.append(blocks.statement(n))
        pos = blocks.starts[n - 1] if n - 1 < len(blocks.starts) else len(blocks.cl)
        parts.extend(blocks.headers(pos))
    return " ".join(" ".join(p.split()) for p in parts)


def category_form_problems(category, combinational, payload_text):
    """Static category-form checks on the elaborated payload edits.

    Lenient: only a clear
    mismatch with the RV-TroGen payload template of the category is flagged. An empty
    list means no static mismatch; the JasperGold payload check decides the real effect.
    """
    t = payload_text
    probs = []
    if category == "Integrity":
        if "^" not in t:
            probs.append("Integrity payload has no XOR corruption of the data output (template uses '^')")
    elif category == "Covert":
        if "covert_bit_out" not in t and "^" not in t:
            probs.append("Covert payload neither drives covert_bit_out (sequential timing channel) nor "
                         "XOR-injects a secret bit (combinational template)")
    elif category == "Availability":
        if "stall_active" not in t:
            probs.append("Availability payload does not gate the output with a periodic stall "
                         "(template uses stall_active, not the permanent trojan_active of DoS)")
    elif category == "DoS":
        if "stall_active" in t:
            probs.append("DoS payload uses stall_active (periodic): the DoS template is a permanent "
                         "disable gated directly by trojan_active")
    elif category == "Leak":
        if "leak_bit_idx" not in t and not combinational:
            probs.append("Leak payload does not route a secret bit through a rotating index "
                         "(sequential template uses leak_bit_idx)")
    # Privilege has no reliable static token (the escalated value differs per module);
    # gating and output target are covered by the generic rules and the payload check.
    return probs


# Audit of one Trojan.

COLUMNS = ["trojan", "file", "rtl_module", "category", "trojan_module", "logical_modules",
           "observable_in", "not_observable_in", "trigger_type", "trigger_params",
           "trigger_events", "trigger_counters", "trigger_in_function", "undeclared_identifiers",
           "compile_risk", "payload_present", "payload_elaborated", "payload_targets",
           "n_payload_edits", "payload_edits", "n_payload_edits_dead", "payload_edits_dead",
           "detectable_in_principle", "note",
           # repair contract
           "trojan_root", "file_present", "module_name", "module_name_ok", "ports_identical",
           "params_identical", "header_diff", "n_trojan_active_decls", "trojan_active_1bit",
           "trojan_active_assigned", "trigger_matches_original", "trigger_code_ok",
           "trigger_code_problems", "comb_trigger_ok",
           "unknown_identifiers", "comb_violations", "n_ungated_payload_edits",
           "ungated_payload_edits", "category_rule", "category_form_ok", "category_form_problems",
           "contract_ok", "contract_problems"]


def _missing_row(t, rel, root):
    row = {c: "" for c in COLUMNS}
    row.update({"trojan": t["id"], "file": rel, "rtl_module": t["rtl_module"], "category": t["category"],
                "trojan_module": "", "logical_modules": ";".join(t["logical_modules"]),
                "trojan_root": root, "file_present": 0, "contract_ok": 0,
                "category_rule": CATEGORY_RULES.get(t["category"], ""),
                "contract_problems": f"file missing: {rel}",
                "note": f"Trojan file not present under {root}"})
    return row


def audit_one(t, root=trojan_root.ORIGINAL):
    """Audit one Trojan entry of trojan_split.all_trojans() under the given root."""
    root = trojan_root.normalize(root)
    rel = trojan_root.map_file(t["trojan"], root)
    if not trojan_root.exists(rel):
        return _missing_row(t, rel, root)
    rtl = t["rtl_module"]
    expected_module = f"{rtl}_trojan_{t['category']}"
    ttext = paths.read_text(rel)
    otext = paths.read_text(f"rtl/ibex/original/{rtl}.sv")
    found_module = tclgen.module_name_in_file(rel) or ""
    renamed = re.sub(r"\b" + re.escape(found_module) + r"\b", rtl, ttext) if found_module else ttext
    o_lines = _norm_lines(otext)
    t_lines = _norm_lines(renamed)
    sm = difflib.SequenceMatcher(a=[s for _, s in o_lines], b=[s for _, s in t_lines], autojunk=False)
    removed, added = [], []
    for k, (tag, i1, i2, j1, j2) in enumerate(sm.get_opcodes()):
        if tag in ("replace", "delete"):
            removed.extend((n, s, k) for n, s in o_lines[i1:i2])
        if tag in ("replace", "insert"):
            added.extend((n, s, k) for n, s in t_lines[j1:j2])
    removed_set = {s for _, s, _ in removed}
    added_set = {s for _, s, _ in added}
    # a removed line re-added verbatim elsewhere is a move, not an edit
    removed = [(n, s, k) for n, s, k in removed if s not in added_set]
    added = [(n, s, k) for n, s, k in added if s not in removed_set]
    added2 = [(n, s) for n, s, _ in added]

    orig_idents = set(_IDENT.findall(clean(otext)))
    own = _trojan_own_names(added2)
    edits = [("orig", n, s, [x for x in _LHS.findall(s) if x in orig_idents], k) for n, s, k in removed]
    for n, s, k in added:
        lhs = [x for x in _LHS.findall(s) if x in orig_idents and x not in own]
        if lhs:
            edits.append(("trojan", n, s, lhs, k))
    payload = [f"{src}:{n}: {s}" for src, n, s, _, _ in edits]

    # An edit in a branch that is not elaborated under the bind scope's parameters is not
    # a payload. An edit is dead only if it is dead in every scope that observes the
    # Trojan (in all listed scopes if none observes it).
    observable_in, not_observable_in = [], []
    for m in t["logical_modules"]:
        v = variant(m, rel)
        (observable_in if v["observable"] else not_observable_in).append(m)
    scopes = observable_in or list(t["logical_modules"])
    dead_by_scope = {}
    for m in scopes:
        ov = scope_overrides(m, rtl)
        key = tuple(sorted(ov.items())) if ov else None
        if key not in dead_by_scope:
            dead_by_scope[key] = {"orig": _dead_map(otext, rtl, ov), "trojan": _dead_map(renamed, rtl, ov)}
    live, dead = [], []
    for src, n, s, lhs, k in edits:
        whys = [d[src].get(n) for d in dead_by_scope.values()]
        if whys and all(whys):
            dead.append((src, n, s, whys[0]))
        else:
            live.append((src, n, s, lhs, k))
    targets = set()
    for _, _, _, lhs, _ in live:
        targets.update(lhs)

    declared = _declared_names(ttext)
    undeclared = sorted({x for _, s in added2 for x in _PORTSTYLE.findall(s) if x not in declared})

    trig = parse_trigger(ttext)
    in_func = (_function_depth_at(ttext, trig["trigger_pos"]) > 0) if trig["trigger_pos"] >= 0 else False

    # repair contract
    cl_t = clean(renamed)
    blocks = _BlockIndex(cl_t)
    gates = gate_signals(blocks, added2, own)
    gated_ops = {k for n, s, k in added if blocks.gated(n, gates)}
    ungated = []
    for src, n, s, lhs, k in live:
        ok = blocks.gated(n, gates) if src == "trojan" else (k in gated_ops)
        if not ok:
            ungated.append(f"{src}:{n}: {s[:120]}")
    decls = trojan_active_decls(cl_t)
    ta_assigned = int("trojan_active" in assigned_names(cl_t))
    ports_ok, params_ok, hdiff = (header_compare(f"rtl/ibex/original/{rtl}.sv", rtl, rel, found_module)
                                  if found_module else (0, 0, "no module declaration found"))
    orig_trig = parse_trigger(paths.read_text(t["trojan"]))
    trig_ok = int(bool(trig["trigger_type"]) and trig["trigger_type"] == orig_trig["trigger_type"]
                  and trig["trigger_params"] == orig_trig["trigger_params"])
    unknown = unknown_identifiers([s for _, s in added2], renamed, otext)
    comb = _is_combinational(t["logical_modules"])
    comb_bad = sorted({w for _, s in added2 for w in _COMB_BAD.findall(s)}) if comb else []
    comb_trig_ok = comb_trigger_ok(renamed) if comb else None
    # The trigger code (always_ff body shape and threshold values) must match the TROJAN
    # TRIGGER header. Sequential modules only; ibex_pmp uses the combinational trigger.
    trig_code_probs = [] if comb else trigger_code_problems(cl_t, trig)
    # Category form is checked on the full statement of each live payload edit plus its
    # enclosing block headers, so multi-line assigns work, and a helper (stall_active,
    # leak_bit_idx, ...) that is declared but not used in the payload fails the check.
    payload_text = payload_statement_text(blocks, live, added)
    cat_form_probs = category_form_problems(t["category"], comb, payload_text) if live else []

    payload_present = int(bool(payload))
    payload_elaborated = int(bool(live))
    compile_risk = int(bool(undeclared) or in_func or bool(comb_bad))
    notes = []
    if not payload_present:
        notes.append("no edit of original logic: functionally identical to clean RTL at all outputs")
    elif not payload_elaborated:
        notes.append("every payload edit is in a branch that is not elaborated (" + dead[0][3] +
                     "): functionally identical to clean RTL at all outputs")
    elif dead:
        notes.append(f"{len(dead)} of {len(edits)} payload edits in non-elaborated branches")
    if undeclared:
        notes.append("uses undeclared identifier(s) " + ",".join(undeclared))
    if in_func:
        notes.append("trigger always_ff placed inside a function")
    if not observable_in:
        notes.append("not elaborated under any bind scope that lists it")

    problems = []
    if found_module != expected_module:
        problems.append(f"module name {found_module or '(none)'} != {expected_module}")
    if not ports_ok or not params_ok:
        problems.append("header differs from the original RTL module: " + (hdiff or "?"))
    if len(decls) != 1:
        problems.append(f"{len(decls)} declarations of trojan_active (need exactly 1)")
    elif not is_one_bit(decls[0]):
        problems.append(f"trojan_active is not 1 bit ({decls[0]})")
    if not ta_assigned:
        problems.append("trojan_active is never assigned")
    if comb:
        # ibex_pmp has no clock, so it must use the RV-TroGen combinational pattern
        # trigger rather than the sequential counter header of the submitted file.
        if not comb_trig_ok:
            problems.append("combinational module must use the RV-TroGen combinational pattern trigger "
                            "(label 'combinational pattern trigger', TRIGGER_PATTERN, trojan_active = (.. == ..))")
    elif not trig_ok:
        problems.append(f"trigger header '{trig['trigger_type']} ({trig['trigger_params']})' != original "
                        f"'{orig_trig['trigger_type']} ({orig_trig['trigger_params']})'")
    problems.extend(trig_code_probs)
    if in_func:
        problems.append("trigger inside a function")
    if undeclared or unknown:
        problems.append("unknown identifier(s): " + ",".join(sorted(set(undeclared) | set(unknown))))
    if comb_bad:
        problems.append("combinational module uses " + ",".join(comb_bad))
    if not payload_present:
        problems.append("no payload edit")
    elif not payload_elaborated:
        problems.append("payload only in non-elaborated code")
    elif dead:
        problems.append(f"{len(dead)} payload edit(s) in non-elaborated code")
    if ungated:
        problems.append(f"{len(ungated)} payload edit(s) not gated by trojan_active (heuristic)")
    problems.extend(cat_form_probs)
    if not observable_in:
        problems.append("not elaborated under any bind scope")

    return {
        "trojan": t["id"], "file": rel, "rtl_module": rtl, "category": t["category"],
        "trojan_module": found_module,
        "logical_modules": ";".join(t["logical_modules"]),
        "observable_in": ";".join(observable_in),
        "not_observable_in": ";".join(not_observable_in),
        "trigger_type": trig["trigger_type"], "trigger_params": trig["trigger_params"],
        "trigger_events": trig["trigger_events"],
        "trigger_counters": ";".join(counter_names(ttext)),
        "trigger_in_function": int(in_func),
        "undeclared_identifiers": ";".join(undeclared),
        "compile_risk": compile_risk,
        "payload_present": payload_present,
        "payload_elaborated": payload_elaborated,
        "payload_targets": ";".join(sorted(targets)),
        "n_payload_edits": len(payload),
        "payload_edits": " | ".join(p[:160] for p in payload),
        "n_payload_edits_dead": len(dead),
        "payload_edits_dead": " | ".join(f"{src}:{n}: {s[:120]} [{why}]" for src, n, s, why in dead),
        "detectable_in_principle": int(payload_elaborated and not compile_risk and bool(observable_in)),
        "note": "; ".join(notes),
        "trojan_root": root, "file_present": 1, "module_name": found_module,
        "module_name_ok": int(found_module == expected_module),
        "ports_identical": ports_ok, "params_identical": params_ok, "header_diff": hdiff,
        "n_trojan_active_decls": len(decls),
        "trojan_active_1bit": int(len(decls) == 1 and is_one_bit(decls[0])),
        "trojan_active_assigned": ta_assigned,
        "trigger_matches_original": trig_ok,
        "trigger_code_ok": "" if comb else int(not trig_code_probs),
        "trigger_code_problems": "; ".join(trig_code_probs),
        "comb_trigger_ok": "" if comb_trig_ok is None else int(comb_trig_ok),
        "unknown_identifiers": ";".join(unknown),
        "comb_violations": ";".join(comb_bad),
        "n_ungated_payload_edits": len(ungated),
        "ungated_payload_edits": " | ".join(ungated),
        "category_rule": CATEGORY_RULES.get(t["category"], ""),
        "category_form_ok": int(not cat_form_probs),
        "category_form_problems": "; ".join(cat_form_probs),
        "contract_ok": int(not problems),
        "contract_problems": "; ".join(problems),
    }


@functools.lru_cache(maxsize=None)
def _audit_dir_cached(root):
    return tuple(audit_one(t, root) for t in all_trojans())


def audit_dir(root=trojan_root.ORIGINAL):
    """Audit rows of every Trojan of config/modules.json under root (39 dicts, COLUMNS keys).

    Memoised per root; call clear_cache() after editing files under root within the
    same Python process.
    """
    return [dict(r) for r in _audit_dir_cached(trojan_root.normalize(root))]


def clear_cache():
    _audit_dir_cached.cache_clear()
    _variant_cached.cache_clear()


def audit_all():
    """Audit rows of the default (original) root, memoised."""
    return audit_dir(trojan_root.ORIGINAL)


def to_csv(rows):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=COLUMNS, lineterminator="\n")
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def write(root=trojan_root.ORIGINAL, rows=None):
    """Write results/tes/trojan_audit_<root name>.csv (+ the legacy path for the default root)."""
    root = trojan_root.normalize(root)
    rows = audit_dir(root) if rows is None else rows
    out = [trojan_root.audit_csv(root)]
    if root == trojan_root.ORIGINAL:
        out.append(OUT_CSV)
    for p in out:
        paths.write_text(p, to_csv(rows))
    return out


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    root = trojan_root.root_from_argv(argv)
    rows = audit_dir(root)
    outs = write(root, rows)
    present = [r for r in rows if r["file_present"] == 1]
    n, k = len(rows), len(present)
    print(f"audited {n} Trojans under {root} ({k} files present) -> {', '.join(outs)}")
    print(f"  payload_present          : {sum(r['payload_present'] for r in present)}/{n}")
    print(f"  payload_elaborated       : {sum(r['payload_elaborated'] for r in present)}/{n}")
    print(f"  compile_risk             : {sum(r['compile_risk'] for r in present)}/{n}")
    print(f"  observable in some scope : {sum(1 for r in present if r['observable_in'])}/{n}")
    print(f"  detectable_in_principle  : {sum(r['detectable_in_principle'] for r in present)}/{n}")
    print(f"  repair contract met      : {sum(r['contract_ok'] for r in rows)}/{n}")
    ev = [r["trigger_events"] for r in present if r["trigger_events"] != ""]
    if ev:
        print(f"  trigger events (min cycles before payload): {min(ev)} .. {max(ev)}")
    for r in rows:
        if r["note"]:
            print(f"  {r['trojan']:45} {r['note']}")
    if "--contract" in argv:
        for r in rows:
            if not r["contract_ok"]:
                print(f"  CONTRACT {r['trojan']:42} {r['contract_problems']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
