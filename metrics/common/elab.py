"""Parameter-aware elaboration status of RTL lines.

JasperGold elaborates every top with its default parameters (the AutoTrans scripts
pass no overrides) and propagates the parameter overrides written on each
sub-module instance. Lines inside a branch whose condition is a constant that
evaluates to false are never elaborated, so no cone of influence can contain
them and they must not be counted among the security-critical lines L_M.

This module walks the module body as a statement tree and gives every source
line one of three statuses:

  live     the line is elaborated in at least one instance of the module;
  dead     every instance places the line in a non-elaborated branch;
  unknown  a branch condition is a constant expression this evaluator cannot
           compute (e.g. it uses a struct-typed parameter); kept and flagged.

Branches that are resolved:
  * generate ``if (<const>) ... else ...`` and generate ``case (<const>)``;
  * generate ``for (genvar i = ...; ...; ...)`` (unrolled; a line is live if
    it is live in any iteration, dead if the loop has no iteration);
  * procedural ``if``/``case`` whose condition is a constant expression
    (only parameters, localparams, genvars and package constants), e.g.
    ``if (WritebackStage) begin : g_writeback_mepc_save`` inside always_comb.
    Synthesis and formal tools constant-fold these, so their logic cannot be
    in any COI either.
A condition that mentions any signal is not constant: both branches keep the
status of the enclosing scope.

Per-line status is the most-alive status of the tokens on the line (a line
like ``end else begin : g_x`` belongs to both branches and stays live). The
evaluator is small (stdlib only) and returns ``None`` (unknown) for anything
it does not understand; it never guesses a value.
"""
import re
from dataclasses import dataclass, field

from .svtext import SV_KEYWORDS, tokenize

LIVE, UNKNOWN, DEAD = "live", "unknown", "dead"
_RANK = {DEAD: 0, UNKNOWN: 1, LIVE: 2}


def st_min(a, b):
    return a if _RANK[a] <= _RANK[b] else b


def st_max(a, b):
    return a if _RANK[a] >= _RANK[b] else b


class NonConst(Exception):
    """The expression references a signal (not a parameter/constant)."""


# Constant expression evaluator.
_NUM_RE = re.compile(r"(\d*)\s*'([sS]?)([bBoOdDhH])\s*([0-9a-fA-FxXzZ_?]+)")
_BASES = {"b": 2, "o": 8, "d": 10, "h": 16}


def parse_number(text):
    t = text.replace("_", "")
    if re.fullmatch(r"\d+", t):
        return int(t)
    if re.fullmatch(r"'[01]", t):
        return int(t[1])
    m = _NUM_RE.fullmatch(t)
    if m:
        digits = m.group(4)
        if re.search(r"[xXzZ?]", digits):
            return None
        try:
            return int(digits, _BASES[m.group(3).lower()])
        except ValueError:
            return None
    return None


def _clog2(v):
    if v is None or not isinstance(v, int) or v < 0:
        return None
    return 0 if v <= 1 else (v - 1).bit_length()


_BINARY = [
    ["||"], ["&&"], ["|"], ["^", "~^", "^~"], ["&"],
    ["==", "!=", "===", "!=="], ["<", "<=", ">", ">="],
    ["<<", ">>", "<<<", ">>>"], ["+", "-"], ["*", "/", "%"], ["**"],
]


def _apply(op, a, b):
    if a is None or b is None:
        return None
    if isinstance(a, str) or isinstance(b, str):
        if op in ("==", "==="):
            return int(a == b)
        if op in ("!=", "!=="):
            return int(a != b)
        return None
    try:
        return {
            "|": lambda: a | b, "^": lambda: a ^ b, "&": lambda: a & b,
            "==": lambda: int(a == b), "!=": lambda: int(a != b),
            "===": lambda: int(a == b), "!==": lambda: int(a != b),
            "<": lambda: int(a < b), "<=": lambda: int(a <= b),
            ">": lambda: int(a > b), ">=": lambda: int(a >= b),
            "<<": lambda: a << b, ">>": lambda: a >> b, "<<<": lambda: a << b, ">>>": lambda: a >> b,
            "+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b,
            "/": lambda: a // b if b else None, "%": lambda: a % b if b else None,
            "**": lambda: a ** b if 0 <= b < 64 else None,
        }[op]()
    except (KeyError, TypeError, ValueError):
        return None


class _Expr:
    def __init__(self, toks, env):
        self.t = toks
        self.i = 0
        self.env = env

    def peek(self):
        return self.t[self.i].text if self.i < len(self.t) else None

    def take(self):
        tok = self.t[self.i]
        self.i += 1
        return tok

    def parse(self):
        v = self.ternary()
        if self.i != len(self.t):
            return None
        return v

    def ternary(self):
        c = self.binary(0)
        if self.peek() == "?":
            self.take()
            a = self.ternary()
            if self.peek() != ":":
                raise ValueError("bad ternary")
            self.take()
            b = self.ternary()
            if c is None:
                return a if a == b else None
            return a if c else b
        return c

    def binary(self, lvl):
        if lvl >= len(_BINARY):
            return self.unary()
        a = self.binary(lvl + 1)
        while self.peek() in _BINARY[lvl]:
            op = self.take().text
            b = self.binary(lvl + 1)
            if op == "||":
                a = 1 if (a or b) else (None if (a is None or b is None) else 0)
            elif op == "&&":
                a = 0 if (a == 0 or b == 0) else (None if (a is None or b is None) else 1)
            else:
                a = _apply(op, a, b)
        return a

    def unary(self):
        p = self.peek()
        if p in ("!", "-", "+", "~", "&", "|", "^", "~&", "~|", "~^", "^~"):
            self.take()
            v = self.unary()
            if v is None or isinstance(v, str):
                return None
            if p == "!":
                return int(not v)
            if p == "-":
                return -v
            if p == "+":
                return v
            return None      # bitwise/reduction ops need the width: unknown
        return self.primary()

    def primary(self):
        if self.i >= len(self.t):
            raise ValueError("unexpected end")
        tok = self.take()
        if tok.text == "(":
            v = self.ternary()
            if self.peek() != ")":
                raise ValueError("missing )")
            self.take()
            return self._selects(v)
        if tok.kind == "num":
            return parse_number(tok.text)
        if tok.kind == "str":
            return tok.text[1:-1]
        if tok.kind == "sys":
            args = self._call_args()
            if tok.text == "$clog2" and len(args) == 1:
                return _clog2(args[0])
            return None
        if tok.kind == "id":
            name = tok.text
            if self.peek() == "::" and self.i + 1 < len(self.t) and self.t[self.i + 1].kind == "id":
                self.take()
                name = self.take().text
            if self.peek() == "(":
                self._call_args()
                return None
            return self._selects(self.env.get(name))
        if tok.text in ("{", "'{"):
            self._skip_to_close("{", "}")
            return None
        raise ValueError(f"unexpected token {tok.text}")

    def _selects(self, v):
        while self.peek() in ("[", "."):
            if self.take().text == ".":
                self.take()
                v = None
                continue
            depth, start = 1, self.i
            while self.i < len(self.t) and depth:
                x = self.take().text
                depth += {"[": 1, "]": -1}.get(x, 0)
            inner = self.t[start:self.i - 1]
            idx = _Expr(inner, self.env).parse() if inner and ":" not in [q.text for q in inner] else None
            v = (v >> idx) & 1 if isinstance(v, int) and isinstance(idx, int) and idx >= 0 else None
        return v

    def _call_args(self):
        if self.peek() != "(":
            return []
        self.take()
        args, start, depth = [], self.i, 1
        while self.i < len(self.t):
            x = self.take().text
            if x in ("(", "[", "{", "'{"):
                depth += 1
            elif x in (")", "]", "}"):
                depth -= 1
                if depth == 0:
                    break
            elif x == "," and depth == 1:
                args.append(self._sub(start, self.i - 1))
                start = self.i
        args.append(self._sub(start, self.i - 1))
        return args

    def _sub(self, a, b):
        try:
            return _Expr(self.t[a:b], self.env).parse() if b > a else None
        except (ValueError, IndexError):
            return None

    def _skip_to_close(self, o, c):
        depth = 1
        while self.i < len(self.t) and depth:
            x = self.take().text
            if x in (o, "'{"):
                depth += 1
            elif x == c:
                depth -= 1


def referenced_ids(toks):
    """Identifiers an expression reads (no field names, no package prefixes)."""
    out = []
    for k, tk in enumerate(toks):
        if tk.kind != "id" or tk.text in SV_KEYWORDS:
            continue
        if k > 0 and toks[k - 1].text == ".":
            continue
        if k + 1 < len(toks) and toks[k + 1].text == "::":
            continue
        out.append(tk.text)
    return out


def const_eval(toks, env):
    """Value of a constant expression; None if not computable.

    Raises NonConst if the expression reads any identifier that is not a
    parameter, localparam, genvar or package constant (i.e. not in env).
    """
    for name in referenced_ids(toks):
        if name not in env:
            raise NonConst(name)
    if not toks:
        return None
    try:
        return _Expr(toks, env).parse()
    except (ValueError, IndexError, RecursionError):
        return None


def eval_text(text, env):
    return const_eval(tokenize(text), env)


# Parameter, localparam and enum declarations.
def _split_depth0(toks, sep):
    parts, cur, d = [], [], 0
    for tk in toks:
        if tk.text in ("(", "[", "{", "'{"):
            d += 1
        elif tk.text in (")", "]", "}"):
            d -= 1
        if tk.text == sep and d == 0:
            parts.append(cur)
            cur = []
        else:
            cur.append(tk)
    parts.append(cur)
    return parts


def decl_assignments(toks):
    """[(name, expr_tokens)] for 'parameter/localparam <type> A = e, B = f'."""
    out = []
    for seg in _split_depth0(toks, ","):
        d, eq = 0, None
        for k, tk in enumerate(seg):
            if tk.text in ("(", "[", "{", "'{"):
                d += 1
            elif tk.text in (")", "]", "}"):
                d -= 1
            elif tk.text == "=" and d == 0:
                eq = k
                break
        if eq is None:
            continue
        lhs = seg[:eq]
        d, name = 0, None
        for tk in lhs:
            if tk.text in ("[", "("):
                d += 1
            elif tk.text in ("]", ")"):
                d -= 1
            elif d == 0 and tk.kind == "id" and tk.text not in SV_KEYWORDS:
                name = tk.text
        if name and "type" not in [q.text for q in lhs]:
            out.append((name, seg[eq + 1:]))
    return out


def header_params(cl, name_end):
    """Parameter (name, expr_tokens) list of a module header '#( ... )'."""
    i = name_end
    imp = re.compile(r"\s*import\s+[\w:*,\s]+;")
    while True:
        mi = imp.match(cl, i)
        if not mi:
            break
        i = mi.end()
    mp = re.compile(r"\s*#\s*\(").match(cl, i)
    if not mp:
        return []
    from .svtext import find_matching
    po = mp.end() - 1
    pc = find_matching(cl, po)
    return decl_assignments(tokenize(cl[po + 1:pc]))


def package_env(cl):
    """Parameter, localparam and enum member values of every package in a cleaned file text."""
    env = {}
    for m in re.finditer(r"\bpackage\s+\w+\s*;(.*?)\bendpackage\b", cl, re.S):
        toks = tokenize(m.group(1))
        stmts, cur, d = [], [], 0
        for tk in toks:
            if tk.text in ("(", "[", "{", "'{"):
                d += 1
            elif tk.text in (")", "]", "}"):
                d -= 1
            if tk.text == ";" and d == 0:
                stmts.append(cur)
                cur = []
            else:
                cur.append(tk)
        for st in stmts:
            if not st:
                continue
            if st[0].text in ("parameter", "localparam"):
                for name, ex in decl_assignments(st[1:]):
                    try:
                        env[name] = const_eval(ex, env)
                    except NonConst:
                        env[name] = None
            elif st[0].text == "typedef" and len(st) > 1 and st[1].text == "enum":
                txt = [q.text for q in st]
                if "{" not in txt:
                    continue
                a = txt.index("{")
                b = len(txt) - 1 - txt[::-1].index("}")
                nxt = 0
                for seg in _split_depth0(st[a + 1:b], ","):
                    if not seg or seg[0].kind != "id":
                        continue
                    nm = seg[0].text
                    if len(seg) > 2 and seg[1].text == "=":
                        try:
                            v = const_eval(seg[2:], env)
                        except NonConst:
                            v = None
                    elif len(seg) == 1:
                        v = nxt
                    else:
                        v = None
                    env[nm] = v
                    nxt = v + 1 if isinstance(v, int) else None
    return env


# Statement-tree scanner over one module body.
_ALWAYS = {"always", "always_ff", "always_comb", "always_latch", "initial", "final"}
_SKIP_TO = {"function": "endfunction", "task": "endtask", "property": "endproperty",
            "sequence": "endsequence", "covergroup": "endgroup", "clocking": "endclocking",
            "checker": "endchecker", "fork": None}
_CASE = {"case", "casez", "casex"}
_PREFIX = {"unique", "unique0", "priority"}
_MAX_ITER = 4096


@dataclass
class InstRec:
    module: str
    name: str
    overrides: dict
    status: str
    line: int


@dataclass
class ScanResult:
    lines: dict = field(default_factory=dict)       # line -> status
    instances: list = field(default_factory=list)   # InstRec
    unknown_conditions: list = field(default_factory=list)  # (line, text)


class BodyScanner:
    def __init__(self, toks, known_modules=()):
        self.t = toks
        self.n = len(toks)
        self.known = set(known_modules)
        self.r = ScanResult()

    def mark(self, k, st):
        ln = self.t[k].line
        old = self.r.lines.get(ln)
        self.r.lines[ln] = st if old is None else st_max(old, st)

    def mark_range(self, a, b, st):
        for k in range(a, min(b, self.n)):
            self.mark(k, st)

    def text(self, k):
        return self.t[k].text if k < self.n else None

    def match_close(self, k):
        """k at an opening bracket; returns index of the matching closer."""
        o = self.t[k].text
        c = {"(": ")", "[": "]", "{": "}", "'{": "}"}[o]
        d = 0
        while k < self.n:
            x = self.t[k].text
            if x in (o, "'{") if o in ("{", "'{") else x == o:
                d += 1
            elif x == c:
                d -= 1
                if d == 0:
                    return k
            k += 1
        return self.n - 1

    def to_semi(self, k):
        """Index of the ';' ending the simple statement starting at k."""
        d = 0
        while k < self.n:
            x = self.t[k].text
            if x in ("(", "[", "{", "'{"):
                d += 1
            elif x in (")", "]", "}"):
                d -= 1
            elif x == ";" and d <= 0:
                return k
            k += 1
        return self.n - 1

    def cond_status(self, a, b, env, st):
        """Status of the then/else branch for condition tokens t[a:b]."""
        try:
            v = const_eval(self.t[a:b], env)
        except NonConst:
            return st, st, False
        if v is None:
            self.r.unknown_conditions.append((self.t[a].line if a < self.n else 0,
                                              " ".join(q.text for q in self.t[a:b])))
            u = st_min(st, UNKNOWN)
            return u, u, True
        return (st, DEAD, True) if v else (DEAD, st, True)

    def run(self, env, st=LIVE):
        k = 0
        while k < self.n:
            k = self.item(k, env, st, proc=False)
        return self.r

    def items_until(self, k, ends, env, st, proc):
        while k < self.n and self.t[k].text not in ends:
            k = self.item(k, env, st, proc)
        return k

    def item(self, k, env, st, proc):
        x = self.t[k].text
        tk = self.t[k]
        if x in ("generate", "endgenerate", ";", "else", "end", "endcase", "join"):
            # stray token; a stray 'end' should not occur, but consuming it keeps the scan moving
            self.mark(k, st)
            return k + 1
        if x in _PREFIX and self.text(k + 1) in _CASE | {"if"}:
            self.mark(k, st)
            return self.item(k + 1, env, st, proc)
        if x == "begin":
            return self.block(k, env, st, proc)
        if x == "if":
            return self.if_stmt(k, env, st, proc)
        if x == "for":
            return self.for_stmt(k, env, st, proc)
        if x in _CASE:
            return self.case_stmt(k, env, st, proc)
        if x in _ALWAYS:
            self.mark(k, st)
            k += 1
            k = self.event_ctl(k, st)
            return self.item(k, env, st, proc=True)
        if x in _SKIP_TO:
            end = _SKIP_TO[x]
            j = k
            while j < self.n and not (self.t[j].text == end or
                                      (end is None and self.t[j].text.startswith("join"))):
                j += 1
            self.mark_range(k, j + 1, st)
            j += 1
            if self.text(j) == ":" and j + 1 < self.n:
                self.mark_range(j, j + 2, st)
                j += 2
            return j
        if x in ("while", "repeat", "foreach") and self.text(k + 1) == "(":
            c = self.match_close(k + 1)
            self.mark_range(k, c + 1, st)
            return self.item(c + 1, env, st, proc=True)
        if x == "forever":
            self.mark(k, st)
            return self.item(k + 1, env, st, proc=True)
        if x == "do" and proc:
            self.mark(k, st)
            j = self.item(k + 1, env, st, proc=True)
            s = self.to_semi(j)
            self.mark_range(j, s + 1, st)
            return s + 1
        if x in ("@", "#") and proc:
            j = self.event_ctl(k, st)
            return self.item(j, env, st, proc=True)
        if tk.kind == "dir":
            self.mark(k, st)
            j = k + 1
            if self.text(j) == "(":
                c = self.match_close(j)
                self.mark_range(j, c + 1, st)
                j = c + 1
            if self.text(j) == ";":
                self.mark(j, st)
                j += 1
            return j
        # label:  name : <statement>
        if tk.kind == "id" and x not in SV_KEYWORDS and self.text(k + 1) == ":":
            self.mark_range(k, k + 2, st)
            return self.item(k + 2, env, st, proc)
        if x in ("parameter", "localparam"):
            s = self.to_semi(k)
            self.mark_range(k, s + 1, st)
            for name, ex in decl_assignments(self.t[k + 1:s]):
                if x == "parameter" and name in env.get("__overrides__", {}):
                    env[name] = env["__overrides__"][name]
                    continue
                try:
                    env[name] = const_eval(ex, env)
                except NonConst:
                    env[name] = None
            return s + 1
        if not proc and tk.kind == "id" and x not in SV_KEYWORDS:
            j = self.instance(k, env, st)
            if j is not None:
                return j
        s = self.to_semi(k)
        self.mark_range(k, s + 1, st)
        return s + 1

    def event_ctl(self, k, st):
        """Skip '@(...)', '@*', '@ id', '#delay' starting at k (if present)."""
        if self.text(k) == "@":
            self.mark(k, st)
            k += 1
            if self.text(k) == "(":
                c = self.match_close(k)
                self.mark_range(k, c + 1, st)
                return c + 1
            self.mark(k, st)
            return k + 1
        if self.text(k) == "#":
            self.mark(k, st)
            k += 1
            if self.text(k) == "(":
                c = self.match_close(k)
                self.mark_range(k, c + 1, st)
                return c + 1
            self.mark(k, st)
            return k + 1
        return k

    def block(self, k, env, st, proc):
        self.mark(k, st)
        k += 1
        if self.text(k) == ":" and k + 1 < self.n:
            self.mark_range(k, k + 2, st)
            k += 2
        inner = dict(env)
        k = self.items_until(k, ("end",), inner, st, proc)
        if k < self.n:
            self.mark(k, st)
            k += 1
            if self.text(k) == ":" and k + 1 < self.n:
                self.mark_range(k, k + 2, st)
                k += 2
        return k

    def if_stmt(self, k, env, st, proc):
        self.mark(k, st)
        if self.text(k + 1) != "(":
            return k + 1
        c = self.match_close(k + 1)
        self.mark_range(k + 1, c + 1, st)
        then_st, else_st, _ = self.cond_status(k + 2, c, env, st)
        j = self.item(c + 1, env, then_st, proc)
        if self.text(j) == "else":
            self.mark(j, st)
            j = self.item(j + 1, env, else_st, proc)
        return j

    def for_stmt(self, k, env, st, proc):
        self.mark(k, st)
        if self.text(k + 1) != "(":
            return k + 1
        c = self.match_close(k + 1)
        self.mark_range(k + 1, c + 1, st)
        parts = _split_depth0(self.t[k + 2:c], ";")
        body = c + 1
        var = None
        init = parts[0] if parts else []
        for q, tk in enumerate(init):
            if tk.text == "=":
                ids = [p for p in init[:q] if p.kind == "id" and p.text not in SV_KEYWORDS]
                var = ids[-1].text if ids else None
                init_ex = init[q + 1:]
                break
        if proc or var is None or len(parts) != 3:
            inner = dict(env)
            if var:
                inner.pop(var, None)     # runtime loop variable: not a constant
            return self.item(body, inner, st, proc)
        cond, step = parts[1], parts[2]
        try:
            v = const_eval(init_ex, env)
        except NonConst:
            v = None
        end = None
        iters = 0
        while True:
            e_i = dict(env)
            e_i[var] = v
            try:
                cv = const_eval(cond, e_i) if v is not None else None
            except NonConst:
                cv = None
            if cv is None or iters >= _MAX_ITER:
                e_i[var] = None
                self.r.unknown_conditions.append((self.t[k].line, "for " + " ".join(q.text for q in cond)))
                end = self.item(body, e_i, st_min(st, UNKNOWN), proc)
                break
            if not cv:
                if iters == 0:
                    end = self.item(body, e_i, DEAD, proc)
                break
            end = self.item(body, e_i, st, proc)
            iters += 1
            v = self._step(step, var, e_i)
        return end

    @staticmethod
    def _step(step, var, env):
        txt = [q.text for q in step]
        try:
            if txt in ([var, "++"], ["++", var]):
                return env[var] + 1
            if txt in ([var, "--"], ["--", var]):
                return env[var] - 1
            if len(txt) > 2 and txt[0] == var and txt[1] in ("+=", "-="):
                d = const_eval(step[2:], env)
                return None if d is None else env[var] + (d if txt[1] == "+=" else -d)
            if len(txt) > 2 and txt[0] == var and txt[1] == "=":
                return const_eval(step[2:], env)
        except (NonConst, TypeError):
            return None
        return None

    def case_stmt(self, k, env, st, proc):
        self.mark(k, st)
        if self.text(k + 1) != "(":
            return k + 1
        c = self.match_close(k + 1)
        self.mark_range(k + 1, c + 1, st)
        try:
            sel = const_eval(self.t[k + 2:c], env)
            sel_const = True
        except NonConst:
            sel, sel_const = None, False
        j = c + 1
        if self.text(j) == "inside":
            self.mark(j, st)
            j += 1
            sel_const = False
        runtime = not sel_const
        unknown = sel_const and sel is None
        matched = False
        while j < self.n and self.t[j].text != "endcase":
            if self.t[j].text == "default":
                self.mark(j, st)
                j += 1
                if self.text(j) == ":":
                    self.mark(j, st)
                    j += 1
                if runtime:
                    ist = st
                elif unknown:
                    ist = st_min(st, UNKNOWN)
                else:
                    ist = DEAD if matched else st
                j = self.item(j, env, ist, proc)
                continue
            # labels up to ':' at depth 0
            a, d = j, 0
            while j < self.n:
                x = self.t[j].text
                if x in ("(", "[", "{", "'{"):
                    d += 1
                elif x in (")", "]", "}"):
                    d -= 1
                elif x == ":" and d == 0:
                    break
                j += 1
            self.mark_range(a, j + 1, st)
            ist = st
            if not runtime:
                vals = []
                for seg in _split_depth0(self.t[a:j], ","):
                    try:
                        vals.append(const_eval(seg, env))
                    except NonConst:
                        runtime = True
                        break
                if runtime:
                    ist = st
                elif unknown or any(v is None for v in vals):
                    unknown = True
                    ist = st_min(st, UNKNOWN)
                elif not matched and sel in vals:
                    matched = True
                    ist = st
                else:
                    ist = DEAD
            j = self.item(j + 1, env, ist, proc)
        if j < self.n:
            self.mark(j, st)
            j += 1
        return j

    def instance(self, k, env, st):
        """Parse 'mod [#(...)] name [dims] (conns) [, name2 (...)];' or return None."""
        mod = self.t[k].text
        j = k + 1
        overrides = {}
        if self.text(j) == "#":
            if self.text(j + 1) != "(":
                return None
            c = self.match_close(j + 1)
            inner = self.t[j + 2:c]
            q = 0
            while q < len(inner):
                if inner[q].text == "." and q + 2 < len(inner) and inner[q + 2].text == "(":
                    pname = inner[q + 1].text
                    # matching ')' inside inner
                    d, r = 0, q + 2
                    while r < len(inner):
                        if inner[r].text == "(":
                            d += 1
                        elif inner[r].text == ")":
                            d -= 1
                            if d == 0:
                                break
                        r += 1
                    try:
                        overrides[pname] = const_eval(inner[q + 3:r], env)
                    except NonConst:
                        overrides[pname] = None
                    q = r + 1
                else:
                    q += 1
            j = c + 1
        if not (j + 1 < self.n and self.t[j].kind == "id" and self.t[j].text not in SV_KEYWORDS):
            return None
        names = []
        while j < self.n and self.t[j].kind == "id":
            names.append(self.t[j].text)
            j += 1
            while self.text(j) == "[":
                j = self.match_close(j) + 1
            if self.text(j) != "(":
                return None
            j = self.match_close(j) + 1
            if self.text(j) == ",":
                j += 1
                continue
            break
        if self.text(j) != ";":
            return None
        self.mark_range(k, j + 1, st)
        for nm in names:
            self.r.instances.append(InstRec(mod, nm, overrides, st, self.t[k].line))
        return j + 1


# Instance hierarchy.
@dataclass
class Node:
    """One elaborated instance context of a module (shared for equal params)."""
    module: str
    file: str
    params: dict
    cap: str
    lines: dict                                     # line -> status (capped)
    children: dict = field(default_factory=dict)    # inst name -> [Node]
    unknown_conditions: list = field(default_factory=list)

    def status(self, line):
        return self.lines.get(line, UNKNOWN)

    def site_status(self, lines):
        """Most-alive status over the lines of a statement that carry tokens.

        Blank and comment lines inside a multi-line statement have no status.
        """
        sts = [self.lines[ln] for ln in lines if ln in self.lines]
        if not sts:
            return UNKNOWN
        best = sts[0]
        for x in sts[1:]:
            best = st_max(best, x)
        return best


def _freeze(d):
    return tuple(sorted((k, v) for k, v in d.items() if not k.startswith("__")))


class Elaboration:
    """Elaboration of the hierarchy under `top` with default parameters."""

    def __init__(self, design, top, top_overrides=None):
        self.design = design
        self.top = top
        self._memo = {}
        self.root = self._node(top, dict(top_overrides or {}), LIVE)

    def _node(self, mname, overrides, cap):
        d = self.design
        mod = d.modules[mname]
        env = dict(d.pkg_env)
        for name, ex in mod.params:
            if name in overrides:
                env[name] = overrides[name]
            else:
                try:
                    env[name] = const_eval(ex, env)
                except NonConst:
                    env[name] = None
        params = {name: env.get(name) for name, _ in mod.params}
        key = (mname, _freeze(params), cap)
        if key in self._memo:
            return self._memo[key]
        env["__overrides__"] = dict(overrides)
        res = BodyScanner(d.body_tokens(mname), d.modules).run(env, LIVE)
        lines = {ln: st_min(s, cap) for ln, s in res.lines.items()}
        node = Node(mname, mod.file, params, cap, lines, {}, res.unknown_conditions)
        self._memo[key] = node
        for inst in res.instances:
            if inst.status == DEAD or inst.module not in d.modules:
                continue
            child = self._node(inst.module, inst.overrides, st_min(cap, inst.status))
            lst = node.children.setdefault(inst.name, [])
            if child not in lst:
                lst.append(child)
        return node

    def nodes_of(self, mname):
        return [n for n in self._memo.values() if n.module == mname]

    def all_nodes(self):
        return list(self._memo.values())


def status_in(nodes, lines):
    """Most-alive status of `lines` over the instance contexts `nodes`.

    With no context (the module is never elaborated under the top) the
    result is DEAD.
    """
    best = None
    for nd in nodes:
        s = nd.site_status(lines)
        best = s if best is None else st_max(best, s)
    return DEAD if best is None else best
