"""Parser for JasperGold ``report -results`` text files.

Real format (inputs/bec/fpv_baseline/*.txt, JasperGold 2024.06p002):

    ---[ <embedded> ]-------------------------------------------
    [1]   ibex_controller.u_cf_assert._assert_1               proven   PRE  Infinite  0.000 s
    [2]   ibex_controller.u_cf_assert._assert_1:precondition1 covered  PRE         1  0.000 s
    [8]   ibex_controller.u_cf_assert._assert_4:precondition1 covered  N       2 - 4  0.002 s

Columns: index, name, result, engine, bound, time. Only 'proven' and
'covered' appear in our reports so far; other result words are mapped
conservatively (see STATUS_MAP) and never to 'proven'.

The status of an assertion row is one of
    proven | cex | undetermined | error
and of a cover or precondition row one of
    covered | unreachable | undetermined | error

Run:  python3 -m metrics.common.jg_results <report.txt> [--csv out.csv]
"""
import csv
import io
import re
import sys
from dataclasses import dataclass, asdict

# Raw JasperGold result word -> status. A word not listed maps to 'error'
# (kept verbatim in result_raw), so it can never count as proven. Only
# 'proven' and 'covered' have appeared in our reports; the other words are
# mapped by their meaning; they do not occur in the shipped reports.
STATUS_MAP = {
    "proven": "proven",
    "cex": "cex",
    "ar_cex": "cex",              # cex relative to an assumption
    "covered": "covered",
    "ar_covered": "covered",
    "unreachable": "unreachable",
    "undetermined": "undetermined",
    "unprocessed": "undetermined",
    "processing": "undetermined",
    "waiting": "undetermined",
    "bounded_proven": "undetermined",  # a bounded proof is not a full proof
    "error": "error",
}

_ROW_RE = re.compile(r"^\s*\[(\d+)\]\s+(\S+)\s+(\S+)\s*(.*?)\s*$")
_TASK_RE = re.compile(r"^-+\[\s*(.+?)\s*\]-+\s*$")
_TIME_RE = re.compile(r"(\d+(?:\.\d+)?)\s*s$")


@dataclass
class JGRow:
    index: int
    name: str            # full JasperGold property name
    result_raw: str
    status: str
    engine: str
    bound: str
    time_s: object       # float or None
    task: str
    role: str            # assertion | precondition | cover
    parent: str          # for preconditions: the assertion name; else ''


def _split_tail(tail):
    """Split 'ENGINE BOUND TIME s' (engine/bound may be missing)."""
    time_s = None
    mt = _TIME_RE.search(tail)
    if mt:
        time_s = float(mt.group(1))
        tail = tail[:mt.start()].strip()
    parts = tail.split()
    engine, bound = "", ""
    if parts:
        first = parts[0]
        # engine names (PRE, Hp, N, Ht, B, ...) start with a letter; a bound is
        # a number, 'Infinite' or a range such as '2 - 4'.
        if first == "-" or (re.match(r"^[A-Za-z][A-Za-z0-9_]*$", first) and first != "Infinite"):
            engine = first
            bound = " ".join(parts[1:])
        else:
            bound = " ".join(parts)
    return engine, bound, time_s


def parse_report(text):
    rows = []
    task = ""
    for ln in text.splitlines():
        mt = _TASK_RE.match(ln.strip())
        if mt:
            task = mt.group(1)
            continue
        m = _ROW_RE.match(ln)
        if not m:
            continue
        idx, name, res, tail = int(m.group(1)), m.group(2), m.group(3), m.group(4)
        engine, bound, time_s = _split_tail(tail)
        if ":precondition" in name:
            role, parent = "precondition", name.split(":precondition")[0]
        elif re.search(r"(^|\.)_?cover_?\d*$|:cover", name) or res in ("covered", "unreachable", "ar_covered"):
            role, parent = "cover", ""
        else:
            role, parent = "assertion", ""
        key = res.lower()
        status = STATUS_MAP.get(key, "error")
        if role == "assertion" and status in ("covered", "unreachable"):
            status = "error"   # an assertion row cannot be 'covered'
        if role != "assertion" and status in ("proven", "cex"):
            status = "error"   # a cover row cannot be 'proven'
        rows.append(JGRow(idx, name, res, status, engine, bound, time_s, task, role, parent))
    return rows


def parse_report_file(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return parse_report(fh.read())


def header_info(text):
    info = {}
    for key, pat in (("version", r"^\s*(\d{4}\.\d+\S*)\s+\d+ bits"),
                     ("host", r"Host Name:\s*(\S+)"),
                     ("printed_on", r"Printed on:\s*(.+?)\s*$"),
                     ("working_directory", r"Working Directory:\s*(\S+)")):
        m = re.search(pat, text, re.M)
        if m:
            info[key] = m.group(1)
    return info


def assertion_rows(rows):
    return [r for r in rows if r.role == "assertion"]


def suffix_after_top(name):
    """'ibex_controller_trojan_Leak.u_cf_assert._assert_1' -> 'u_cf_assert._assert_1'."""
    return name.split(".", 1)[1] if "." in name else name


def map_to_inventory(rows, assertions, module=None):
    """Match report rows to inventory assertions by name suffix after the top.

    Returns (matched, missing, extra):
      matched: {assertion_name: JGRow}
      missing: inventory assertions with no row in the report
      extra:   assertion rows in the report that are not in the inventory
    The top-level prefix is ignored so the same mapping works when the top is
    renamed (Trojan modules are called e.g. ibex_controller_trojan_Leak).
    """
    inv = [a for a in assertions if module is None or a.module == module]
    by_suffix = {}
    for r in assertion_rows(rows):
        by_suffix.setdefault(suffix_after_top(r.name), r)
    matched, missing = {}, []
    used = set()
    for a in inv:
        r = by_suffix.get(a.jg_suffix)
        if r is None:
            missing.append(a.name)
        else:
            matched[a.name] = r
            used.add(a.jg_suffix)
    extra = [r.name for r in assertion_rows(rows) if suffix_after_top(r.name) not in used]
    return matched, missing, extra


def precondition_status(rows, assertion_row):
    """Statuses of the ':preconditionN' covers of one assertion row."""
    return [r.status for r in rows if r.role == "precondition" and r.parent == assertion_row.name]


CSV_COLUMNS = ["index", "name", "result_raw", "status", "engine", "bound", "time_s", "task", "role", "parent"]


def to_csv(rows):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_COLUMNS, lineterminator="\n")
    w.writeheader()
    for r in rows:
        w.writerow(asdict(r))
    return buf.getvalue()


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print(__doc__)
        return 2
    rows = parse_report_file(argv[0])
    text = to_csv(rows)
    if "--csv" in argv:
        out = argv[argv.index("--csv") + 1]
        with open(out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
