"""Small SystemVerilog text utilities (no full parser; stdlib only).

All functions keep character offsets and line numbers stable so that line
numbers reported by later stages match the original source files.
"""
import re
from dataclasses import dataclass

SV_KEYWORDS = set("""
accept_on alias always always_comb always_ff always_latch and assert assign
assume automatic before begin bind bins binsof bit break buf bufif0 bufif1 byte
case casex casez cell chandle checker class clocking cmos config const
constraint context continue cover covergroup coverpoint cross deassign default
defparam design disable dist do edge else end endcase endchecker endclass
endclocking endconfig endfunction endgenerate endgroup endinterface endmodule
endpackage endprimitive endprogram endproperty endspecify endsequence endtable
endtask enum event eventually expect export extends extern final first_match
for force foreach forever fork forkjoin function generate genvar global
highz0 highz1 if iff ifnone ignore_bins illegal_bins implements implies import
incdir include initial inout input inside instance int integer interconnect
interface intersect join join_any join_none large let liblist library local
localparam logic longint macromodule matches medium modport module nand
negedge nettype new nexttime nmos nor noshowcancelled not notif0 notif1 null
or output package packed parameter pmos posedge primitive priority program
property protected pull0 pull1 pulldown pullup pulsestyle_ondetect
pulsestyle_onevent pure rand randc randcase randsequence rcmos real realtime
ref reg reject_on release repeat restrict return rnmos rpmos rtran rtranif0
rtranif1 s_always s_eventually s_nexttime s_until s_until_with scalared
sequence shortint shortreal showcancelled signed small soft solve specify
specparam static string strong strong0 strong1 struct super supply0 supply1
sync_accept_on sync_reject_on table tagged task this throughout time
timeprecision timeunit tran tranif0 tranif1 tri tri0 tri1 triand trior trireg
type typedef union unique unique0 unsigned until until_with untyped use uwire
var vectored virtual void wait wait_order wand weak weak0 weak1 while wildcard
wire with within wor xnor xor
""".split())

# Longest operators first, so the regex alternation takes '<<=' before '<<'.
_OPS = [
    "|->", "|=>", "<<<=", ">>>=", "<<=", ">>=", "<<<", ">>>", "===", "!==",
    "==?", "!=?", "<->", "##", "::", "<=", ">=", "==", "!=", "&&", "||", "<<",
    ">>", "->", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "++", "--",
    "**", "~&", "~|", "~^", "^~", "'{",
]
_TOKEN_RE = re.compile(
    r"(?P<ws>\s+)"
    r"|(?P<str>\"(?:\\.|[^\"\\])*\")"
    r"|(?P<num>\d*\s*'[sS]?[bBoOdDhH]\s*[0-9a-fA-FxXzZ_?]+|'[01xXzZ](?![\w{])|\d[\d_]*(?:\.\d+)?)"
    r"|(?P<sys>\$[A-Za-z_]\w*)"
    r"|(?P<dir>`[A-Za-z_]\w*)"
    r"|(?P<id>[A-Za-z_]\w*|\\\S+)"
    r"|(?P<op>" + "|".join(re.escape(o) for o in _OPS) + r"|[^\s\w])"
)

ASSIGN_OPS = {"=", "<=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
              "<<=", ">>=", "<<<=", ">>>="}


@dataclass
class Token:
    kind: str   # id, sys, num, str, dir, op
    text: str
    pos: int    # offset in the text
    line: int   # 1-based line number


def strip_comments(text):
    """Replace // and /* */ comments with spaces; keep newlines and offsets."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            for k in range(i, j):
                out[k] = " "
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            for k in range(i, j):
                if out[k] != "\n":
                    out[k] = " "
            i = j
        else:
            i += 1
    return "".join(out)


def mask_preprocessor(text, defines=()):
    """Blank out preprocessor directive lines and inactive `ifdef branches.

    Only `define names seen in active code and ``defines`` count as defined.
    The BEC scripts passed no +define+, so by default nothing is defined
    (`ifdef X -> inactive, `ifndef X -> active). Macro *invocations* such as
    `ASSERT(...) are left in place (they contain no assignments).
    """
    defined = set(defines)
    lines = text.split("\n")
    stack = []  # list of (parent_active, this_branch_active, any_branch_taken)
    active = True
    out = []
    for ln in lines:
        s = ln.strip()
        m = re.match(r"`(ifdef|ifndef|elsif|else|endif|define|undef|include|timescale)\b\s*(\w*)", s)
        if m:
            d, name = m.group(1), m.group(2)
            if d in ("ifdef", "ifndef"):
                cond = (name in defined) if d == "ifdef" else (name not in defined)
                stack.append((active, active and cond, cond))
                active = active and cond
            elif d == "elsif":
                parent, _, taken = stack.pop()
                cond = (not taken) and (name in defined)
                stack.append((parent, parent and cond, taken or cond))
                active = parent and cond
            elif d == "else":
                parent, _, taken = stack.pop()
                stack.append((parent, parent and not taken, True))
                active = parent and not taken
            elif d == "endif":
                parent, _, _ = stack.pop() if stack else (True, True, True)
                active = parent
            elif d == "define" and active:
                defined.add(name)
            elif d == "undef" and active:
                defined.discard(name)
            out.append(" " * len(ln))
            continue
        out.append(ln if active else " " * len(ln))
    return "\n".join(out)


def clean(text, defines=()):
    """strip_comments + mask_preprocessor (offset/line preserving)."""
    return mask_preprocessor(strip_comments(text), defines)


def line_starts(text):
    starts = [0]
    for m in re.finditer("\n", text):
        starts.append(m.end())
    return starts


def line_of(starts, pos):
    """1-based line number of offset ``pos`` given line_starts()."""
    lo, hi = 0, len(starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if starts[mid] <= pos:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1


def tokenize(text, base_pos=0, base_line=1):
    toks = []
    line = base_line
    for m in _TOKEN_RE.finditer(text):
        kind = m.lastgroup
        val = m.group(kind)
        if kind == "ws":
            line += val.count("\n")
            continue
        toks.append(Token(kind, val, base_pos + m.start(), line))
        line += val.count("\n")
    return toks


_PAIRS = {"(": ")", "[": "]", "{": "}"}


def find_matching(text, open_idx):
    """Index of the bracket matching text[open_idx] (one of ( [ {), or -1."""
    o = text[open_idx]
    c = _PAIRS[o]
    depth = 0
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        if ch == o:
            depth += 1
        elif ch == c:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def top_level_positions(text, needles):
    """Yield (pos, needle) for needles occurring outside any (), [], {}."""
    depth = 0
    i, n = 0, len(text)
    ordered = sorted(needles, key=len, reverse=True)
    while i < n:
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0:
            for nd in ordered:
                if text.startswith(nd, i):
                    yield i, nd
                    i += len(nd) - 1
                    break
        i += 1


def split_top_level(text, sep=","):
    parts, depth, cur = [], 0, []
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def norm_ws(s):
    return re.sub(r"\s+", " ", s).strip()


def strip_outer_parens(s):
    s = s.strip()
    while s.startswith("(") and find_matching(s, 0) == len(s) - 1:
        s = s[1:-1].strip()
    return s


@dataclass
class IdentRef:
    name: str         # base identifier
    path: str         # dotted field path, e.g. exc_cause_o.irq_int
    in_brackets: bool  # appears only inside [...] (index expression)
    pkg_scoped: bool   # ibex_pkg::NAME


def identifier_refs(expr):
    """Identifiers used in an expression with field paths.

    Skips keywords, system functions, numbers, the field names after '.',
    and the package part of ``pkg::NAME`` (NAME is returned with
    pkg_scoped=True).
    """
    toks = tokenize(expr)
    refs = []
    depth_br = 0
    i = 0
    while i < len(toks):
        t = toks[i]
        if t.text == "[":
            depth_br += 1
        elif t.text == "]":
            depth_br -= 1
        if t.kind == "id" and t.text not in SV_KEYWORDS:
            prev = toks[i - 1].text if i > 0 else ""
            nxt = toks[i + 1].text if i + 1 < len(toks) else ""
            if prev == ".":
                i += 1
                continue
            if nxt == "::":
                # package name; the next identifier is the scoped item
                if i + 2 < len(toks) and toks[i + 2].kind == "id":
                    refs.append(IdentRef(toks[i + 2].text, toks[i + 2].text, depth_br > 0, True))
                i += 3
                continue
            path = t.text
            j = i + 1
            while j < len(toks):
                if toks[j].text == "[":
                    # skip an index/select: a[...] .field keeps the field path
                    d, k = 0, j
                    while k < len(toks):
                        if toks[k].text == "[":
                            d += 1
                        elif toks[k].text == "]":
                            d -= 1
                            if d == 0:
                                break
                        k += 1
                    if k + 2 < len(toks) and toks[k + 1].text == "." and toks[k + 2].kind == "id":
                        j = k + 1
                        continue
                    break
                if j + 1 < len(toks) and toks[j].text == "." and toks[j + 1].kind == "id":
                    path += "." + toks[j + 1].text
                    j += 2
                    continue
                break
            refs.append(IdentRef(t.text, path, depth_br > 0, False))
        i += 1
    return refs


def unique(seq):
    seen, out = set(), []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out
