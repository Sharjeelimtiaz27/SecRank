"""SAPC decision rule (pure logic, no I/O).

Why a direct query "path i -> fail_A" does not work.  On clean RTL every
assertion is proven (the BEC baseline covers 67 of the 68; ie_SEC_3 of ie_ex
is not proven there yet and the base session checks it in each run), so each fail wire fail_A is
constant 0 in every reachable state.  A functional path "i -> ... -> fail_A"
in the unmodified design never exists, and SAPC would be 0 for every
assertion.  A path can end in fail_A only once the security signal s may
deviate from its correct value, so the question is split in two:

  Q1(i, s)  SPV, base design:            can a change of input i change s?
  W(s, A)   design D_s with s cut         can some deviation of s make A fail?
            (stopat: s becomes a free input)
            asked twice:
              W_fpv: FPV of the original assertion A on D_s   (cex -> path)
              W_spv: SPV  s -> fail_A on D_s                    (cex -> path)
            They are equivalent whenever A is proven on the clean design
            (the rule above), so they cross-check each other.

  (i, s) is in P_M          iff  Q1(i, s) = path   (for an input s: (s, s) only)
  (i, s) is watched by A    iff  Q1(i, s) = path  and  W(s, A) = path

Ideal notion (I1): at some cycle t on some clean trace, s(t) depends on i,
and some deviation of s from t on makes A fail.  "watched" never misses an
I1 pair (Lemma 2) and "unwatched" is exact (Lemma 3); "watched" can
over-count when every context where s depends on i differs from every
context where A sees a deviation of s (Lemma 4, with an example).
"""

PATH, NO_PATH = "path", "no_path"
UNDET, ERROR, MISSING, NOT_RUN = "undetermined", "error", "missing", "not_run"
INCONSISTENT = "inconsistent"
DEFINITE = (PATH, NO_PATH)

WATCHED, UNWATCHED, UNKNOWN = "watched", "unwatched", "unknown"
PAIR_CLASSES = (WATCHED, UNKNOWN, INCONSISTENT, UNWATCHED)
REACHED_POINT = (WATCHED,)
REACHED_MAX = (WATCHED, UNKNOWN, INCONSISTENT)    # everything not proven 'unwatched'


def fpv_to_answer(status):
    """FPV status of the original assertion on D_s -> path answer."""
    if status == "cex":
        return PATH
    if status == "proven":
        return NO_PATH
    if status == "undetermined":
        return UNDET
    if status in ("", None, "missing"):
        return MISSING
    return ERROR


def combine_w(fpv, spv):
    """(answer, source) for W(s, A) from the FPV and SPV forms.

    Both definite but different gives 'inconsistent' (by Lemma 1 they must agree).
    FPV is preferred because it uses the BEC FPV flow and the unchanged assertion."""
    if fpv in DEFINITE and spv in DEFINITE:
        if fpv != spv:
            return INCONSISTENT, "fpv!=spv"
        return fpv, "fpv+spv"
    if fpv in DEFINITE:
        return fpv, "fpv"
    if spv in DEFINITE:
        return spv, "spv"
    return UNDET if UNDET in (fpv, spv) else (ERROR if ERROR in (fpv, spv) else MISSING), "none"


def classify_pair(c1, w):
    """Class of (i, s, A) for a pair in P_M (c1 == 'path' or 'trivial')."""
    if c1 not in (PATH, "trivial"):
        raise ValueError(f"classify_pair called for a pair outside P_M (c1={c1})")
    if w == PATH:
        return WATCHED
    if w == NO_PATH:
        return UNWATCHED
    if w == INCONSISTENT:
        return INCONSISTENT
    return UNKNOWN


# Brute-force reference model; the unit tests use it to check Lemmas 1-4.

def brute_force(f, g, n_x, i_vals=(0, 1), s_vals=(0, 1)):
    """Ground truth on a one-step (combinational) toy design.

    s = g(i, x), fail_A = f(i, x, s), x in [0, 2**n_x).  The caller chooses f
    so that A is proven on the clean design, i.e. f(i, x, g(i, x)) == 0 everywhere.
    Returns what an exact functional SPV / FPV would answer, and the ideal I1.
    """
    xs = range(1 << n_x)
    yn = lambda b: PATH if b else NO_PATH
    q1 = any(g(ia, x) != g(ib, x) for x in xs for ia in i_vals for ib in i_vals)
    # D_s: s is a free input sigma
    w_fpv = any(f(i, x, sg) for x in xs for i in i_vals for sg in s_vals)
    w_spv = any(f(i, x, sa) != f(i, x, sb) for x in xs for i in i_vals for sa in s_vals for sb in s_vals)
    dep = [x for x in xs if any(g(ia, x) != g(ib, x) for ia in i_vals for ib in i_vals)]
    i1 = any(f(i, x, sg) for x in dep for i in i_vals for sg in s_vals)
    clean_ok = all(not f(i, x, g(i, x)) for x in xs for i in i_vals)
    return {"q1": yn(q1), "w_fpv": yn(w_fpv), "w_spv": yn(w_spv), "I1": i1, "clean_proven": clean_ok}
