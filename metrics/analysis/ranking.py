"""Ranking validation of the 68 baseline assertions (paper: Ranking Validation).

    py -3 -m metrics.analysis.ranking   ->  results/analysis/ranking.json

Per assertion: AER (results/aqrs/aer_per_assertion.csv, column aer), SAPC
(results/aqrs/sapc_per_assertion.csv, column sapc_contrib) and AQS = (AER + SAPC) / 2.  An
assertion is detecting when it detects at least one Trojan (results/tes/trigger_free/
per_assertion.csv, column n_detected).  Reported:

  scores          AUC of each score against detecting / not detecting, with a stratified
                  bootstrap 95% CI and a one-sided label-permutation p
  top_bottom_10   detecting assertions among the 10 highest / lowest AQS, with ties at the cut
                  resolved both ways
  chance_top_10   probability that 10 assertions drawn at random contain at least as many
                  detecting ones as the top 10 (hypergeometric)
  spearman_aer_sapc  rank correlation of the two metrics

AUC = Mann-Whitney U / (n_pos * n_neg), ties count half; 0.50 is chance.  Everything is seeded:
each cell's RNG is SEED xor crc32 of the cell label (never hash(), which is randomised per
process); 10,000 bootstrap resamples and 10,000 permutations.
"""
import csv
import json
import os
import random
import sys
import zlib
from math import comb

from metrics.common import paths

SEED = 20261118
N_BOOT = 10000
N_PERM = 10000
ALPHA = 0.05
POPULATION = "all 68 (PRIMARY)"     # part of every cell label, hence of every seed
OUT = "results/analysis/ranking.json"


def rp(*p):
    return os.path.join(paths.REPO_ROOT, *p)


def cell_rng(label):
    """Deterministic per-cell RNG. crc32, not hash(): hash() is randomised."""
    return random.Random(SEED ^ zlib.crc32(label.encode("utf-8")))


# ------------------------------------------------------------------ statistics ---

def auc(pos, neg):
    """P(a detecting assertion scores above a non-detecting one); ties count half."""
    if not pos or not neg:
        return None
    w = sum((1.0 if p > n else 0.5 if p == n else 0.0) for p in pos for n in neg)
    return w / (len(pos) * len(neg))


def split(sub, score):
    pos = [d[score] for d in sub if d["det"] > 0]
    neg = [d[score] for d in sub if d["det"] == 0]
    return pos, neg


def pct(sorted_vals, q):
    """Percentile by linear interpolation on the sorted sample."""
    if not sorted_vals:
        return None
    i = q * (len(sorted_vals) - 1)
    lo = int(i)
    hi = min(lo + 1, len(sorted_vals) - 1)
    return sorted_vals[lo] + (i - lo) * (sorted_vals[hi] - sorted_vals[lo])


def bootstrap_ci(pos, neg, label, n_boot=N_BOOT):
    """Stratified percentile CI: the two groups are resampled separately, sizes preserved."""
    rng = cell_rng("boot|" + label)
    vals = []
    for _ in range(n_boot):
        bp = [pos[rng.randrange(len(pos))] for _ in pos]
        bn = [neg[rng.randrange(len(neg))] for _ in neg]
        vals.append(auc(bp, bn))
    vals.sort()
    return {"lo": pct(vals, ALPHA / 2), "hi": pct(vals, 1 - ALPHA / 2)}


def permutation(sub, score, obs, label, n_perm=N_PERM):
    """One-sided p: shuffle the detection LABELS (group sizes fixed), scores stay put."""
    rng = cell_rng("perm|" + label)
    xs = [d[score] for d in sub]
    n_pos = sum(1 for d in sub if d["det"] > 0)
    idx = list(range(len(xs)))
    ge = 0
    for _ in range(n_perm):
        rng.shuffle(idx)
        a = auc([xs[i] for i in idx[:n_pos]], [xs[i] for i in idx[n_pos:]])
        if a >= obs - 1e-12:
            ge += 1
    return (1.0 + ge) / (1.0 + n_perm)


def ranks(values):
    """Average ranks (1-based); ties share the mean rank."""
    order = sorted(range(len(values)), key=lambda i: values[i])
    out = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        for k in range(i, j + 1):
            out[order[k]] = (i + j) / 2.0 + 1
        i = j + 1
    return out


def spearman(x, y):
    rx, ry = ranks(x), ranks(y)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    cov = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    vx = sum((a - mx) ** 2 for a in rx) ** 0.5
    vy = sum((b - my) ** 2 for b in ry) ** 0.5
    return cov / (vx * vy)


def hypergeom_tail(n_total, n_success, n_draw, k_min):
    """P(X >= k_min) for X ~ Hypergeometric(n_total, n_success, n_draw)."""
    return sum(comb(n_success, k) * comb(n_total - n_success, n_draw - k)
               for k in range(k_min, min(n_success, n_draw) + 1)) / comb(n_total, n_draw)


# ----------------------------------------------------------------------- input ---

def load():
    """One record per baseline assertion, ordered by (module, assertion)."""
    def rows(rel):
        with open(rp(*rel.split("/")), encoding="utf-8") as fh:
            return {(r["module"], r["assertion"]): r for r in csv.DictReader(fh)}
    aer = rows("results/aqrs/aer_per_assertion.csv")
    sapc = rows("results/aqrs/sapc_per_assertion.csv")
    tes = rows("results/tes/trigger_free/per_assertion.csv")
    data = []
    for k in sorted(tes):
        a, s = float(aer[k]["aer"]), float(sapc[k]["sapc_contrib"])
        data.append({"a": k[1], "det": int(tes[k]["n_detected"]), "aer": a, "sapc": s,
                     "aqs": (a + s) / 2})
    return data


def topk(data, k=10):
    s = sorted(data, key=lambda d: -d["aqs"])
    out = {}
    for name, seq in (("top", s), ("bottom", s[::-1])):
        cut = seq[k - 1]["aqs"]
        sure = [d for d in seq if (d["aqs"] > cut if name == "top" else d["aqs"] < cut)]
        tied = [d for d in seq if d["aqs"] == cut]
        need = k - len(sure)
        hit_sure = sum(1 for d in sure if d["det"] > 0)
        hit_tied = sum(1 for d in tied if d["det"] > 0)
        lo = hit_sure + max(0, need - (len(tied) - hit_tied))
        hi = hit_sure + min(need, hit_tied)
        out[name] = {"detecting_min": lo, "detecting_max": hi, "tied_at_cut": len(tied)}
    return out


def main():
    data = load()
    n, n_det = len(data), sum(1 for d in data if d["det"] > 0)
    out = {"seed": SEED, "definition": "AQS = (AER + SAPC) / 2", "scores": {}}
    for s in ("aer", "sapc", "aqs"):
        pos, neg = split(data, s)
        obs = auc(pos, neg)
        cell = "%s|%s" % (POPULATION, s)
        b = bootstrap_ci(pos, neg, cell)
        p = permutation(data, s, obs, cell)
        out["scores"][s] = {"auc": obs, "ci95": [b["lo"], b["hi"]], "p_one_sided": p}
        print("%-5s AUC %.3f  95%% CI [%.3f, %.3f]  p = %.4f" % (s, obs, b["lo"], b["hi"], p))
    out["top_bottom_10"] = topk(data)
    top = out["top_bottom_10"]["top"]["detecting_min"]
    out["n_assertions"], out["n_detecting"] = n, n_det
    out["chance_top_10"] = {"detecting_in_top_10": top,
                            "p_random_10_at_least_as_many": hypergeom_tail(n, n_det, 10, top)}
    out["spearman_aer_sapc"] = spearman([d["aer"] for d in data], [d["sapc"] for d in data])
    print("top/bottom 10:", out["top_bottom_10"])
    print("%d of %d assertions detect; P(>= %d detecting in a random 10) = %.4f"
          % (n_det, n, top, out["chance_top_10"]["p_random_10_at_least_as_many"]))
    print("Spearman(AER, SAPC) = %.3f" % out["spearman_aer_sapc"])
    with open(rp(*OUT.split("/")), "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
