#!/usr/bin/env bash
# SAPC (Security Assertion Path Coverage) runs. Call from anywhere; the script changes to the repo root.
#
#   bash jasper/sapc/run_sapc.sh smoke              1 JasperGold run, then the calibration check
#   bash jasper/sapc/run_sapc.sh gen [m ...]        write build/sapc/* (no JasperGold)
#   bash jasper/sapc/run_sapc.sh runs [m ...]       gen + all JasperGold runs (combined mode:
#                                                   one run per module; SAPC_SPLIT=1 for one
#                                                   run per session)
#   bash jasper/sapc/run_sapc.sh runs_pregen [m ..] runs WITHOUT regenerating -- for a JasperGold
#                                                   host without Python 3.10: generate elsewhere
#                                                   and copy build/sapc + build/checkers
#   bash jasper/sapc/run_sapc.sh compute            parse reports -> results/aqrs/sapc_*.csv
#
# Environment: JG_BIN (default jg), PY (default python3), SAPC_SPLIT=1.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 2
PY="${PY:-python3}"
STAGE=aqrs_sapc
CMD="${1:-}"
shift || true

need_fail_wires() {
  if [ ! -f build/checkers/csr_fail_wires.sv ]; then
    echo "run_sapc.sh: build/checkers/*_fail_wires.sv missing; generating (python3 -m metrics.common.checkers)"
    "$PY" -m metrics.common.checkers || exit 2
  fi
}

case "$CMD" in
  smoke)
    need_fail_wires
    "$PY" -m metrics.sapc.gen_sapc smoke || exit 2
    bash jasper/run_jg.sh "$STAGE" smoke smoke_sapc jasper/sapc/smoke_sapc.tcl
    echo "---- calibration"
    "$PY" -m metrics.sapc.calib
    ;;
  gen)
    need_fail_wires
    "$PY" -m metrics.sapc.gen_sapc runs "$@"
    ;;
  runs|runs_pregen)
    # 'runs_pregen' skips generation, for a JasperGold host whose Python is older
    # than 3.10 (the generator uses dataclasses): build/sapc/* is generated on
    # another machine and copied over. build/ is gitignored.
    if [ "$CMD" = "runs" ]; then
      need_fail_wires
      "$PY" -m metrics.sapc.gen_sapc runs "$@" || exit 2
    else
      if [ ! -f build/sapc/runs_combined.txt ]; then
        echo "run_sapc.sh: build/sapc/runs_combined.txt missing." >&2
        echo "  Generate with Python 3.10+:  python -m metrics.sapc.gen_sapc runs" >&2
        echo "  then copy build/sapc and build/checkers into <repo>/build/" >&2
        exit 2
      fi
      if [ ! -f build/checkers/csr_fail_wires.sv ]; then
        echo "run_sapc.sh: build/checkers/*_fail_wires.sv missing; copy them too." >&2
        exit 2
      fi
    fi
    LIST=build/sapc/runs_combined.txt
    if [ "${SAPC_SPLIT:-0}" = "1" ]; then LIST=build/sapc/runs_split.txt; fi
    echo "run_sapc.sh: running $(wc -l < "$LIST") JasperGold job(s) from $LIST"
    FAILED=0
    while read -r st mod run tcl; do
      [ -z "${st:-}" ] && continue
      if [ "$#" -gt 0 ]; then
        case " $* " in *" $mod "*) ;; *) continue ;; esac
      fi
      # stdin from /dev/null so JasperGold cannot consume the job list
      bash jasper/run_jg.sh "$st" "$mod" "$run" "$tcl" < /dev/null > /dev/null || FAILED=$((FAILED + 1))
      echo "run_sapc.sh: done $run (log results/raw/$st/$mod/$run.log)"
      grep -h "SAPC SECTION .* FAILED" "results/raw/$st/$mod/$run.log" 2>/dev/null | head -5
    done < "$LIST"
    echo "run_sapc.sh: finished; $FAILED job(s) returned a non-zero exit code"
    ;;
  compute)
    "$PY" -m metrics.sapc.compute_sapc "$@"
    ;;
  *)
    sed -n '2,12p' "$0"
    exit 2
    ;;
esac
