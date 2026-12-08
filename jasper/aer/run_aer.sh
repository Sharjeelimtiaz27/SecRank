#!/usr/bin/env bash
# JasperGold runs of the two-copy miter variant of AER (metrics/aer/gen_aer.py): a clean copy
# and a tampered copy of the module, compared on the security outputs O_M of
# config/security_outputs.json, minus the tampered signal.  The AER reported in the paper is
# the stopat variant instead (jasper/aer_coi/run_aer_coi.sh); this flow is kept as a
# cross-check and is not read by reproduce.py.
# Run from anywhere; the script changes to the repo root.
#
#   bash jasper/aer/run_aer.sh aer   [m1,m2,...]  phase A: 1 run per module (default all 10)
#   bash jasper/aer/run_aer.sh c2    [m1,...]     phase B: detection latency, needs phase-A reports
#   bash jasper/aer/run_aer.sh am    [m1,...]     cross-check with literal 'assume' (default: do)
# Strict ablation, with the tampered signal kept in O_M: the same modes with the suffix
# _strict (aer_strict | c2_strict | am_strict), written as <m>_aer_strict ...
#
# Environment: JG_BIN (default jg), PYTHON (default python3),
#              AER_PROP_LIMIT (default 600s), AER_SESSION_LIMIT (default 8h), AER_TRACES (0 = no traces)
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 2
PY="${PYTHON:-python3}"
WHAT="${1:-}"
# every logical module in config/modules.json (10, including ie_ex)
ALL="$("$PY" -c 'import json; print(" ".join(sorted(json.load(open("config/modules.json"))["modules"])))')" || exit 2
MODS="${2:-}"
MODS="${MODS//,/ }"
RC=0

X=""
FLAG=""
case "$WHAT" in
  *_strict) WHAT="${WHAT%_strict}"; X="_strict"; FLAG="--strict-om" ;;
esac

case "$WHAT" in
  aer)
    [ -z "$MODS" ] && MODS="$ALL"
    "$PY" -m metrics.aer.gen_aer --phase aer $FLAG --modules "${MODS// /,}" || exit 1
    for m in $MODS; do
      bash jasper/run_jg.sh aer "$m" "${m}_aer${X}" "build/aer/$m/${m}_aer${X}.tcl" || RC=$?
    done
    ;;
  c2)
    [ -z "$MODS" ] && MODS="$ALL"
    "$PY" -m metrics.aer.gen_aer --phase c2 $FLAG --modules "${MODS// /,}" || exit 1
    for m in $MODS; do
      if [ -f "build/aer/$m/${m}_c2${X}.tcl" ]; then
        bash jasper/run_jg.sh aer "$m" "${m}_c2${X}" "build/aer/$m/${m}_c2${X}.tcl" || RC=$?
      else
        echo "run_aer.sh: no C2 run for $m (see the gen_aer message above)"
      fi
    done
    ;;
  am)
    [ -z "$MODS" ] && MODS="do"
    "$PY" -m metrics.aer.gen_aer --phase am $FLAG --modules "${MODS// /,}" || exit 1
    for m in $MODS; do
      bash jasper/run_jg.sh aer "$m" "${m}_am${X}" "build/aer/$m/${m}_am${X}.tcl" || RC=$?
    done
    ;;
  *)
    echo "usage: bash jasper/aer/run_aer.sh aer|c2|am[_strict] [modules,comma,separated]" >&2
    exit 2
    ;;
esac
exit "$RC"
