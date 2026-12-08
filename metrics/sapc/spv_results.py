"""Read SPV results: JasperGold ``report -results`` text plus the session manifest.

Each generated SPV property has a unique name ``sapc_<q>_<k>`` (q = q1, q2,
wit, cal); the manifest (JSON, next to the raw report) records what it asks.
Rows are parsed by metrics.common.jg_results.parse_report.  This module only
maps the raw result word to a path answer, because an SPV result reads the
opposite way to an FPV assertion:

    SPV property  cex     -> 'path'     (data can propagate from source to destination)
    SPV property  proven  -> 'no_path'  (no propagation is possible)

The SPV result words, and how SPV properties are named in ``report -results``,
are checked before use: the smoke-test calibration
(metrics/sapc/calib.py) checks the polarity on a design with known answers
before any SAPC number is computed.  Words missing from SPV_RESULT_MAP become
'error' and bounded or unfinished results become 'undetermined'; neither is
ever read as 'path' or 'no_path'.
"""
import json
import os
import re

from metrics.common import paths
from metrics.common.jg_results import parse_report

PATH, NO_PATH, UNDET, ERROR, MISSING, NOT_RUN = (
    "path", "no_path", "undetermined", "error", "missing", "not_run")

SPV_RESULT_MAP = {
    "cex": PATH,
    "ar_cex": PATH,              # not seen in the shipped reports
    "covered": PATH,             # not seen in the shipped reports; applies if SPV reports its checks as covers
    "ar_covered": PATH,          # not seen in the shipped reports
    "proven": NO_PATH,
    "unreachable": NO_PATH,      # not seen in the shipped reports; cover-style 'no path'
    "undetermined": UNDET,
    "unprocessed": UNDET,
    "processing": UNDET,
    "waiting": UNDET,
    "bounded_proven": UNDET,     # a bounded proof is not a proof of 'no path'
    "error": ERROR,
}

NAME_RE = re.compile(r"(sapc_(?:q1|q2|wit|cal)_\d+)$")


def query_name(kind, k):
    return f"sapc_{kind}_{k:05d}"


def name_in_row(full_name):
    """Our query name inside a reported property name, or None.

    Accepts any prefix (top name, task name, '::', '.'), e.g.
    'ibex_cs_registers.sapc_q1_00001', '<embedded>::sapc_q1_00001'."""
    m = NAME_RE.search(full_name.strip())
    return m.group(1) if m else None


def word_to_answer(word):
    return SPV_RESULT_MAP.get((word or "").strip().lower(), ERROR)


def parse_spv_report(text):
    """{query_name: {'answer', 'raw', 'engine', 'bound', 'time_s', 'row'}}.

    A query reported twice with different raw words becomes 'error'."""
    out = {}
    for r in parse_report(text):
        q = name_in_row(r.name)
        if q is None:
            continue
        rec = {"answer": word_to_answer(r.result_raw), "raw": r.result_raw, "engine": r.engine,
               "bound": r.bound, "time_s": r.time_s, "row": r.name}
        if q in out and out[q]["raw"] != rec["raw"]:
            out[q] = dict(rec, answer=ERROR, raw=f"{out[q]['raw']}|{rec['raw']}")
            continue
        out.setdefault(q, rec)
    return out


def read_manifest(rel_or_abs):
    return json.loads(paths.read_text(rel_or_abs))


def answers_for(manifest, raw_root=None):
    """Join a manifest with its report; returns (answers, problems).

    answers is the manifest's query list with 'answer' and 'raw' added.  The
    answer is 'missing' when the report does not exist or has no row for it."""
    rep = manifest["report"]
    p = rep if os.path.isabs(rep) else paths.rpath(*rep.split("/"))
    if raw_root is not None:
        p = os.path.join(raw_root, manifest["module"], os.path.basename(rep))
    problems = []
    rows = {}
    if os.path.exists(p):
        rows = parse_spv_report(paths.read_text(p))
        if not rows:
            problems.append(f"{rep}: no 'sapc_*' rows found (SPV properties not in report -results?)")
    else:
        problems.append(f"{rep}: report not found")
    out = []
    for q in manifest["queries"]:
        r = rows.get(q["name"])
        d = dict(q)
        if r is None:
            d.update(answer=MISSING, raw="")
        else:
            d.update(answer=r["answer"], raw=r["raw"], engine=r["engine"], bound=r["bound"])
        out.append(d)
    extra = sorted(set(rows) - {q["name"] for q in manifest["queries"]})
    if extra:
        problems.append(f"{rep}: {len(extra)} reported sapc_* rows not in the manifest: {extra[:5]}")
    return out, problems
