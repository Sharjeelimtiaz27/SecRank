#!/usr/bin/env bash
# Run one JasperGold batch job and keep its log.
#
# Usage (from anywhere; the script changes to the repo root):
#   bash jasper/run_jg.sh <stage> <module> <run_name> <tcl_file>
#
#   <stage>     results stage folder, e.g. foundation, aqrs_aer, tes
#   <module>    logical module (pmp csr do eti cf mt ma ie ie_ex ru) or another label
#   <run_name>  unique name of this run; the JasperGold project directory is
#               build/proj/<run_name> (removed first unless KEEP_PROJ=1)
#   <tcl_file>  Tcl script, path relative to the repo root
#
# Environment:
#   JG_BIN     JasperGold binary (default: jg)
#   KEEP_PROJ  set to 1 to keep an existing build/proj/<run_name>
#
# Runs:  $JG_BIN -batch -proj build/proj/<run_name> -tcl <tcl_file>
# (the invocation of the AutoTrans runs), tees the log to
# results/raw/<stage>/<module>/<run_name>.log and returns JasperGold's exit code.
set -u
set -o pipefail

if [ "$#" -ne 4 ]; then
  echo "usage: bash jasper/run_jg.sh <stage> <module> <run_name> <tcl_file>" >&2
  exit 2
fi
STAGE="$1"; MODULE="$2"; RUN="$3"; TCL="$4"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 2
export AQS_ROOT="$ROOT"          # read by jasper/common/paths.tcl

JG="${JG_BIN:-jg}"
if [ ! -f "$TCL" ]; then
  echo "run_jg.sh: Tcl file not found: $TCL (paths are relative to $ROOT)" >&2
  exit 2
fi

LOGDIR="results/raw/$STAGE/$MODULE"
LOG="$LOGDIR/$RUN.log"
PROJ="build/proj/$RUN"
mkdir -p "$LOGDIR" "build/proj"
if [ -e "$PROJ" ] && [ "${KEEP_PROJ:-0}" != "1" ]; then
  rm -rf "$PROJ"
fi

{
  echo "# run_jg.sh $(date '+%Y-%m-%d %H:%M:%S')"
  echo "# cwd: $ROOT"
  echo "# cmd: $JG -batch -proj $PROJ -tcl $TCL"
} > "$LOG"

"$JG" -batch -proj "$PROJ" -tcl "$TCL" 2>&1 | tee -a "$LOG"
RC=${PIPESTATUS[0]}

echo "# exit code: $RC" >> "$LOG"
NERR=$(grep -c -E '^\[?ERROR' "$LOG" || true)
if [ "$NERR" != "0" ]; then
  echo "run_jg.sh: WARNING: $NERR line(s) starting with ERROR in $LOG" >&2
fi
echo "run_jg.sh: $RUN finished with exit code $RC; log: $LOG" >&2
exit "$RC"
