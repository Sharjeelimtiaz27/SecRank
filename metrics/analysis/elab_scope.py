"""Which RTL lines are elaborated under the parameters JasperGold uses.

The Trojan audit must not count an edit as a payload when it sits in a branch that is
never elaborated. Example: the ibex_wb_stage_trojan_DoS edits lie in
'if (WritebackStage) begin : g_writeback_stage', and WritebackStage defaults to 1'b0.

Method (text level, no full SystemVerilog parser):
  1. Parameter values come from the module header ('module M #( parameter ... )') and from
     'localparam' declarations whose value is a constant expression of literals and known
     parameters. Anything else (enum names, package constants, casts) is unknown. When the
     module is not the elaborated top (PMP sits under the wrapper ibex_pmp_fpv), the
     '#( .P(expr) )' overrides of the parent's instantiation are applied, evaluated with
     the parent's own parameters. BEC and TES elaborate the top with default parameters
     (inputs/bec/tcl/*_jg.tcl passes none to 'elaborate').
  2. For every 'if (cond)' (generate-if or procedural if) whose cond is constant: false
     makes the then-branch dead, true makes the else-branch dead, including an 'else if'
     chain. A dead procedural branch is dead logic too, so the scope of the if is irrelevant.
  3. A condition with an unknown identifier, '~', a function call or a system call is
     treated as not constant and marks nothing dead, so a live edit is never hidden.
  4. A source line is dead only when every token on it is in a dead branch. A line such
     as 'end else begin : g_bypass_wb' belongs to both branches and stays live.

Line numbers refer to the source file: metrics.common.svtext.clean masks comments and
inactive `ifdef branches but keeps offsets and line breaks.
"""
import re

from metrics.common.svtext import clean, find_matching, tokenize

_NUM_RE = re.compile(r"^(?:(\d+)\s*)?'([sS]?)([bBoOdDhH])\s*([0-9a-fA-F_]+)$")
_BASES = {"b": 2, "o": 8, "d": 10, "h": 16}
_ALLOWED_OPS = {"(", ")", "!", "&&", "||", "==", "!=", "<", ">", "<=", ">=", "&", "|", "^",
                "+", "-", "*"}


def literal_value(text):
    """Integer value of a SystemVerilog literal, or None (x/z digits, reals, strings)."""
    t = text.replace(" ", "")
    if re.fullmatch(r"\d[\d_]*", t):
        return int(t.replace("_", ""))
    if t in ("'0", "'1"):
        return int(t[1])
    m = _NUM_RE.match(t)
    if m:
        digits = m.group(4).replace("_", "")
        try:
            return int(digits, _BASES[m.group(3).lower()])
        except ValueError:
            return None
    return None


def eval_const(toks, params):
    """True / False if the token list is a constant condition under params, else None."""
    if not toks:
        return None
    py = []
    for tk in toks:
        if tk.kind == "num":
            v = literal_value(tk.text)
            if v is None:
                return None
            py.append(str(v))
        elif tk.kind == "id":
            v = params.get(tk.text)
            if v is None:
                return None
            py.append(str(v))
        elif tk.kind == "op" and tk.text in _ALLOWED_OPS:
            py.append({"!": " not ", "&&": " and ", "||": " or "}.get(tk.text, tk.text))
        else:
            return None
    try:
        val = eval(" ".join(py), {"__builtins__": {}}, {})  # noqa: S307 - digits/operators only
    except Exception:  # noqa: BLE001 - a malformed expression counts as not constant
        return None
    return bool(val)


def _eval_value(toks, params):
    """Integer value of a parameter expression, or None."""
    if len(toks) == 1:
        if toks[0].kind == "num":
            return literal_value(toks[0].text)
        if toks[0].kind == "id":
            return params.get(toks[0].text)
        return None
    py = []
    for tk in toks:
        if tk.kind == "num":
            v = literal_value(tk.text)
        elif tk.kind == "id":
            v = params.get(tk.text)
        elif tk.kind == "op" and tk.text in _ALLOWED_OPS:
            py.append({"!": " not ", "&&": " and ", "||": " or "}.get(tk.text, tk.text))
            continue
        else:
            return None
        if v is None:
            return None
        py.append(str(v))
    try:
        v = eval(" ".join(py), {"__builtins__": {}}, {})  # noqa: S307
    except Exception:  # noqa: BLE001
        return None
    return int(v) if isinstance(v, (int, bool)) else None


def _split_top_level(toks, sep=","):
    parts, cur, depth = [], [], 0
    for tk in toks:
        if tk.text in ("(", "[", "{"):
            depth += 1
        elif tk.text in (")", "]", "}"):
            depth -= 1
        if tk.text == sep and depth == 0:
            parts.append(cur)
            cur = []
        else:
            cur.append(tk)
    if cur:
        parts.append(cur)
    return parts


def _param_items(toks, params, overrides):
    """Assign values for 'parameter|localparam [type] NAME = EXPR' items (comma lists)."""
    for item in _split_top_level(toks):
        eq = next((i for i, t in enumerate(item) if t.text == "="), None)
        if eq is None or eq == 0:
            continue
        name_tok = item[eq - 1]
        if name_tok.kind != "id":
            continue
        name = name_tok.text
        if name in overrides:
            params[name] = overrides[name]
        else:
            params[name] = _eval_value(item[eq + 1:], params)


def module_params(text, module, overrides=None):
    """{parameter name: int value or None} for module (header parameters + localparams)."""
    overrides = overrides or {}
    ctext = clean(text)
    toks = tokenize(ctext)
    params = {}
    i = next((k for k in range(len(toks) - 1)
              if toks[k].text == "module" and toks[k + 1].text == module), None)
    if i is None:
        return params
    # header: first '#' '(' after the module name and before the port list / ';'
    j = i + 2
    while j < len(toks) and toks[j].text not in ("#", "(", ";"):
        if toks[j].text == "import":            # 'module M import pkg::*; #(' form
            while j < len(toks) and toks[j].text != ";":
                j += 1
        j += 1
    body_start = j
    if j + 1 < len(toks) and toks[j].text == "#" and toks[j + 1].text == "(":
        close = find_matching(ctext, toks[j + 1].pos)
        hdr = [t for t in toks if toks[j + 1].pos < t.pos < close]
        body_start = next((x for x in range(j + 1, len(toks)) if toks[x].pos > close), len(toks))
        groups, cur = [], None
        for t in hdr:
            if t.text in ("parameter", "localparam"):
                cur = []
                groups.append(cur)
            elif cur is not None:
                cur.append(t)
        for g in groups:
            _param_items(g, params, overrides)
    # body: parameter / localparam statements up to ';'
    k = body_start
    while k < len(toks):
        if toks[k].text in ("parameter", "localparam"):
            e = k + 1
            while e < len(toks) and toks[e].text != ";":
                e += 1
            _param_items(toks[k + 1:e], params, overrides if toks[k].text == "parameter" else {})
            k = e
        if toks[k].text == "endmodule":
            break
        k += 1
    return params


def instance_overrides(parent_text, child, parent_params):
    """{param: value} from the first 'child #( .P(expr), ... )' instantiation in parent_text."""
    ctext = clean(parent_text)
    m = re.search(r"\b" + re.escape(child) + r"\s*#\s*\(", ctext)
    if not m:
        return {}
    close = find_matching(ctext, m.end() - 1)
    body = ctext[m.end():close]
    out = {}
    for pm in re.finditer(r"\.\s*([A-Za-z_]\w*)\s*\(", body):
        c = find_matching(body, pm.end() - 1)
        expr = tokenize(body[pm.end():c])
        out[pm.group(1)] = _eval_value(expr, parent_params)
    return out


# Statement extents over the token list.
_CASE = {"case", "casez", "casex", "randcase"}


def _match_kw(toks, i, open_kw, close_kw):
    depth = 0
    for k in range(i, len(toks)):
        if toks[k].text in open_kw:
            depth += 1
        elif toks[k].text == close_kw:
            depth -= 1
            if depth == 0:
                return k
    return len(toks) - 1


def _paren_end(toks, i):
    """Index of the ')' matching toks[i] == '('."""
    depth = 0
    for k in range(i, len(toks)):
        if toks[k].text == "(":
            depth += 1
        elif toks[k].text == ")":
            depth -= 1
            if depth == 0:
                return k
    return len(toks) - 1


def stmt_end(toks, i):
    """Index of the last token of the statement (or generate item) starting at toks[i]."""
    n = len(toks)
    if i >= n:
        return n - 1
    t = toks[i].text
    # 'label :' prefix
    if toks[i].kind == "id" and i + 2 < n and toks[i + 1].text == ":" and toks[i + 2].text == "begin":
        return stmt_end(toks, i + 2)
    if t == "begin":
        j = _match_kw(toks, i, {"begin"}, "end")
        if j + 2 < n and toks[j + 1].text == ":" and toks[j + 2].kind == "id":
            j += 2
        return j
    if t in ("unique", "unique0", "priority"):
        return stmt_end(toks, i + 1)
    if t == "if" and i + 1 < n and toks[i + 1].text == "(":
        k = _paren_end(toks, i + 1)
        j = stmt_end(toks, k + 1)
        if j + 1 < n and toks[j + 1].text == "else":
            return stmt_end(toks, j + 2)
        return j
    if t in _CASE:
        return _match_kw(toks, i, _CASE, "endcase")
    if t in ("for", "while", "repeat", "foreach") and i + 1 < n and toks[i + 1].text == "(":
        return stmt_end(toks, _paren_end(toks, i + 1) + 1)
    if t == "forever":
        return stmt_end(toks, i + 1)
    if t in ("always", "always_ff", "always_comb", "always_latch", "initial", "final"):
        j = i + 1
        if j < n and toks[j].text == "@":
            j += 1
            j = _paren_end(toks, j) + 1 if j < n and toks[j].text == "(" else j + 1
        return stmt_end(toks, j)
    depth = 0
    for k in range(i, n):
        if toks[k].text in ("(", "[", "{"):
            depth += 1
        elif toks[k].text in (")", "]", "}"):
            depth -= 1
        elif toks[k].text == ";" and depth <= 0:
            return k
    return n - 1


def dead_lines(text, module, overrides=None):
    """{line: reason} for lines that are not elaborated or never executed under the parameters."""
    params = module_params(text, module, overrides)
    toks = tokenize(clean(text))
    dead = [None] * len(toks)
    n = len(toks)
    for i, tk in enumerate(toks):
        if tk.text != "if" or i + 1 >= n or toks[i + 1].text != "(":
            continue
        k = _paren_end(toks, i + 1)
        val = eval_const(toks[i + 2:k], params)
        if val is None:
            continue
        cond = " ".join(t.text for t in toks[i + 2:k])
        used = sorted({t.text for t in toks[i + 2:k] if t.kind == "id"})
        env = ", ".join(f"{u}={params[u]}" for u in used)
        then_end = stmt_end(toks, k + 1)
        if not val:
            why = f"line {tk.line}: if ({cond}) is false under {env or 'literal values'}"
            for x in range(k + 1, then_end + 1):
                dead[x] = dead[x] or why
        if val and then_end + 1 < n and toks[then_end + 1].text == "else":
            else_end = stmt_end(toks, then_end + 2)
            why = f"line {tk.line}: else of if ({cond}), which is true under {env or 'literal values'}"
            for x in range(then_end + 1, else_end + 1):
                dead[x] = dead[x] or why
    by_line = {}
    for tk, why in zip(toks, dead):
        by_line.setdefault(tk.line, []).append(why)
    return {ln: whys[0] for ln, whys in by_line.items() if all(whys)}
