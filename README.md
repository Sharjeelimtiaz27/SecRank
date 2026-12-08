# SecRank: Formal Ranking and Refinement of Security Assertions for RISC-V Processors

Sharjeel Imtiaz, Uljana Reinsalu, Giorgio Di Natale, Tara Ghasempouri (under submission).

SecRank scores each security assertion on clean RTL, before any Trojan is used, with two
formal metrics. **Assertion Evasion Resistance (AER)**: each net of the assertion's
single-cycle cone is freed with a JasperGold `stopat` (equivalent to an XOR with an
unconstrained test signal) and the assertion is proven again; AER is the share of cone nets
whose corruption makes it fail. **Security Assertion Path Coverage (SAPC)**: JasperGold
Security Path Verification (SPV) finds the input-to-security-signal paths; SAPC is the share
of those paths whose security signal, when freed, makes the assertion fail. The Assertion
Quality Score (AQS) is their mean. The **gap report** lists the cone nets that no assertion
guards and the paths that no assertion watches. A two-step refinement then adds
specification-based security assertions: gap-closing assertions (step 1), and interface
assertions for the unwatched module outputs found by a second SPV pass (step 2). Each added
assertion is kept only if it is proven and non-vacuous on clean RTL. SecRank is evaluated on
lowRISC Ibex with 68 baseline security assertions (from AutoTrans) and 39 hardware Trojans
(generated with RV-TroGen). The AQS ranking puts 8 detecting assertions in its top 10 and none
in its bottom 10; refinement closes 94% of the gaps and raises detection from 12 to 31 of 39
Trojans. All reported numbers are in [RESULTS.md](RESULTS.md).

## Quick start

```
python reproduce.py
```

Python 3.10 or newer, standard library only; JasperGold is not needed. The script reruns
every analysis step on the shipped JasperGold reports (`results/raw/`), rewrites the result
files under `results/` and `RESULTS.md`, and then runs the tests. It takes about three minutes
and ends with

```
Ran 14 tests ...
OK
all steps done; every paper number reproduced
```

`git status` is clean afterwards: the regenerated files are identical to the committed ones.

## Repository layout

```
rtl/ibex/original/              lowRISC Ibex RTL (commit 0a13971f31); see Notes
rtl/ibex/trojaned_security_modules/  the 39 Trojans, one folder per RTL module
rtl/stubs/                      no-op prim_assert used by the formal runs
assertions/
  translated/                   baseline bind files (AutoTrans output) for cf, csr, do, eti, ma, mt, ru
  final/                        ie_id_bind.sv (IE groups 1-2), ie_ex_bind.sv (IE group 3, hand translation)
  fpv/                          pmp_fpv.sv: FPV wrapper holding the 10 PMP assertions
  refined/gapclose/             step 1: the 78 gap-closing assertions as written (+ per-Trojan variants)
  refined/gapclose_kept/        step 1: the 63 kept after the clean-RTL gate
  refined/spec/, spec6/         specification property pool: the 22 interface assertions of step 2
                                are selected from it; all 33 gated properties are part of the
                                exhaustive library (spec6: cs_registers with the IALIGN assumption)
  refined/aqrs/                 PMP wrapper with the specification properties, for re-measurement
config/                         modules (RTL files, tops, assertions, Trojans), security signals,
                                AER cones, property types, Trojan split
inputs/bec/tcl/                 the AutoTrans JasperGold scripts (source of the elaborate options)
metrics/
  common/                       RTL scanner, assertion inventory, fail-wire checkers, TCL preamble
  analysis/                     Trojan evaluation (tes_gen, tes_parse), ranking, RESULTS.md report
  aer/                          AER: cone files -> injection set, stopat runs, scoring
  sapc/                         SAPC: SPV run generation, calibration, scoring
  ars/                          refinement: gap-closing (gapclose), specification properties
                                (specprops), information-flow rules (infoflow), type selection (gapdir)
  aqrs_out/                     second SPV pass over module outputs, detection table, gap closure
  aqrs_gapclose/, aqrs_refined/ re-measurement of AER and SAPC with the added assertions
jasper/                         generated JasperGold TCL and run scripts, one folder per stage
  run_jg.sh                     runs one TCL in batch mode and keeps its log
results/raw/                    JasperGold report files (report -results), per stage
results/                        CSV/JSON results parsed from results/raw/
tests/                          test_paper_numbers.py (every paper number), test_results_md.py
reproduce.py                    regenerates results/ and RESULTS.md, then runs the tests
RESULTS.md                      generated summary of all reported numbers, with sources
```

## Prerequisites

- Analysis (`reproduce.py`): Python 3.10+, no third-party packages.
- Regenerating the raw reports only: Cadence JasperGold 2024.06 with the FPV and SPV apps and a
  licence, on Linux with bash. Every run goes through `bash jasper/run_jg.sh <stage> <module>
  <run_name> <tcl>`, which calls `jg -batch` (override with `JG_BIN`) from the repository root,
  writes the report under `results/raw/<stage>/...` and the log next to it.

## Rerunning the JasperGold stages

Generators write the TCL (commands from the repository root; `python` is Python 3.10+). The
committed TCL under `jasper/` is what the generators write, so a generator only needs rerunning
after a change. One exception: the first AER sweep (`jasper/aer_coi/run_aer_coi.sh`) also freed
23 primary inputs (`*_i`), which `metrics.aer.gen_coi` now skips and `metrics.aer.score` leaves
out of every denominator (freeing an input is a no-op); regenerating that runner drops them.
After the runs, `python reproduce.py` parses the new reports.

| Stage | Generator | Run | Raw reports | Parser |
|---|---|---|---|---|
| Fail wires (needed by SAPC) | `python -m metrics.common.checkers` | - | `build/checkers/` | - |
| Baseline Trojan evaluation (TES), trigger-free | `python -m metrics.analysis.tes_gen` | `bash jasper/tes/run_tes.sh clean` and `... trigger_free` | `results/raw/tes/{clean,trigger_free}/<m>/` | `metrics.analysis.tes_parse --mode trigger_free` |
| AER cone extraction | `jasper/aer/cone_bfs.tcl` (hand-written) | `bash jasper/run_jg.sh aqrs_aer cone cone_bfs jasper/aer/cone_bfs.tcl` | `results/raw/aqrs_aer/cone4/<m>_cones.txt` | `metrics.aer.cones_to_json` -> `config/aer_coi.json`, `config/aer_cones_per_assertion.json` |
| AER stopat runs (one per cone net) | `python -m metrics.aer.gen_coi --config config/aer_coi_initial.json`, then `... --config config/aer_coi.json --baseline config/aer_coi_initial.json --runner jasper/aer_coi/run_aer_coi_new.sh` | `bash jasper/aer_coi/run_aer_coi.sh`, `bash jasper/aer_coi/run_aer_coi_new.sh` | `results/raw/aer_coi/<m>/coi__<m>__<net>.txt` | `metrics.aer.score` |
| SAPC (SPV + cut sessions) | `python -m metrics.sapc.gen_sapc smoke` / `runs` | `bash jasper/sapc/run_sapc.sh smoke`, then `runs` | `results/raw/aqrs_sapc/<m>/` | `metrics.sapc.calib`, `metrics.sapc.compute_sapc` |
| Step 1: gap-closing assertions, clean gate + Trojans | `python -m metrics.ars.gapclose gen` | `bash jasper/ars/gapclose/run_gates.sh`, `bash jasper/ars/gapclose/run_all.sh` | `results/raw/ars_gapclose/{gate,<top>}/` | `metrics.ars.gapclose analyze` |
| Specification properties, clean gate + Trojans | `python -m metrics.ars.specprops gen` (and with `SPEC_ROUND=6`) | `bash jasper/ars/spec/run_gates.sh`, `bash jasper/ars/spec/run_spec.sh` (same under `spec6/`) | `results/raw/ars_spec/`, `results/raw/ars_spec6/` | `metrics.ars.specprops analyze` |
| Information-flow rules (exhaustive library) | `python -m metrics.ars.infoflow clean`, later `... trojan` | `bash jasper/ars/infoflow/run_clean.sh`, `bash jasper/ars/infoflow/run_trojan.sh` | `results/raw/infoflow/{clean,trojan}/` | `metrics.ars.infoflow analyze` |
| Step 2: second SPV pass over module outputs | `python -m metrics.aqrs_out.gen` | `bash jasper/aqrs_out/run_all.sh` | `results/raw/aqrs_out_sapc/<m>/` | `metrics.aqrs_out.analyze` |
| Re-measurement after refinement | `python -m metrics.aqrs_gapclose.gen`, `python -m metrics.aqrs_refined.gen` | `bash jasper/aqrs_gapclose/run_all.sh`, `bash jasper/aqrs_refined/run_all.sh` | `results/raw/aqrs_gapclose_{aer,sapc}/`, `results/raw/aqrs_refined_{aer,sapc}/` | `metrics.aqrs_out.gap_closure` |

The SAPC run scripts are generated into `build/sapc/` (git-ignored). On a JasperGold host
without Python 3.10, generate `build/sapc` and `build/checkers` elsewhere, copy them over and
use `bash jasper/sapc/run_sapc.sh runs_pregen`. `jasper/aer/run_aer.sh` runs a two-copy miter
variant of AER (`metrics.aer.gen_aer`); it is a cross-check and not used for any reported number.

## Where to find each result

| Paper item | Result file | Raw reports | TCL |
|---|---|---|---|
| Ranking validation | `results/analysis/ranking.json` | `results/raw/aer_coi/`, `results/raw/aqrs_sapc/`, `results/raw/tes/trigger_free/` | `jasper/aer_coi/generated/`, `build/sapc/` (from `gen_sapc runs`), `jasper/tes/generated/trigger_free/` |
| Gap report (Table II) | `results/aqrs_out/gap_closure.csv` (`*_before`), from `results/aqrs/aer_unguarded.csv` and `results/aqrs/sapc_pairs.csv` | `results/raw/aer_coi/`, `results/raw/aqrs_sapc/` | as above |
| Trojan detection (Table III) | `results/aqrs_out/tder.csv`, `results/aqrs_out/hit_rate.csv` | `results/raw/tes/trigger_free/`, `results/raw/ars_gapclose/`, `results/raw/ars_spec/`, `results/raw/ars_spec6/`, `results/raw/infoflow/trojan/` | `jasper/tes/generated/trigger_free/`, `jasper/ars/gapclose/runs/`, `jasper/ars/spec/runs/`, `jasper/ars/spec6/runs/`, `jasper/ars/infoflow/trojan/` |
| Gap closure and set AQS (Table IV) | `results/aqrs_out/gap_closure.csv` (`total` row) | `results/raw/aqrs_gapclose_{aer,sapc}/`, `results/raw/aqrs_refined_{aer,sapc}/` | `jasper/aqrs_gapclose/`, `jasper/aqrs_refined/` |
| Clean-RTL gate (78 written, 63 kept) | `results/ars/gapclose/gate.csv` | `results/raw/ars_gapclose/gate/` | `jasper/ars/gapclose/gate_*.tcl` |
| Interface selection (165 / 132 / 91 / 11 / 22) | `results/aqrs_out/gap_outputs.csv`, `results/aqrs_out/selection.csv` | `results/raw/aqrs_out_sapc/` | `jasper/aqrs_out/sapc/` |

Running example (Fig. 4), the LSU request output `data_req_o`:

- AER: no baseline assertion fails when `data_req_o` is freed: row `ma,data_req_o` of
  `results/aqrs/aer_unguarded.csv`, from `results/raw/aer_coi/ma/coi__ma__data_req_o.txt`
  (TCL `jasper/aer_coi/generated/ma/coi__ma__data_req_o.tcl`).
- SAPC: the six input paths into `data_req_o` are all unwatched: rows `module=ma,
  signal=data_req_o` of `results/aqrs/sapc_pairs.csv`, from `results/raw/aqrs_sapc/ma/`.
- Step 2 selects `spec_P_lsu_issue` and `spec_P_obi_hold` for it (`results/aqrs_out/selection.csv`;
  SVA in `assertions/refined/spec/ibex_load_store_unit__spec.sv`).
- The LSU DoS Trojan is missed by the baseline
  (`results/raw/tes/trigger_free/ma/ibex_load_store_unit_trojan_DoS_results.txt`) and caught by
  both interface assertions
  (`results/raw/ars_spec/ibex_load_store_unit/ibex_load_store_unit_trojan_DoS_results.txt`, TCL
  `jasper/ars/spec/runs/spec__ibex_load_store_unit_trojan_DoS.tcl`).

## Notes

- **Trigger-free evaluation.** Every Trojan run cuts the Trojan's activation signal with
  `stopat trojan_active`, so the solver may activate the payload in any cycle. Detection thus
  measures whether an assertion can observe the payload, independent of how rare the trigger is.
- **Raw reports.** `results/raw/` holds the JasperGold `report -results` text files, with the
  host, user and path header lines removed. The JasperGold `.log` files are not included: they
  carry the vendor's confidential-use notice.
- **Recorded inputs.** The gap-closing targets (`results/gapclose/targets.csv`) were drawn from an
  earlier AER gap list, `results/aqrs/aer_coi_unguarded_v2.csv`, computed before a cone-name
  correction; both files are kept as recorded, and the reported AER gaps use the corrected list
  `results/aqrs/aer_unguarded.csv`.
- **Ibex RTL.** `rtl/ibex/original/` is lowRISC Ibex commit `0a13971f31`; it differs from that
  commit only in `ibex_cs_registers.sv` and `ibex_csr.sv`, where the `prim_assert.sv` include is
  disabled. `rtl/stubs/prim_assert.sv` provides no-op assertion macros for the other files.
- `inputs/bec/` holds the JasperGold scripts of AutoTrans (BEC 2026), from which the baseline
  assertions come; the TCL generators read their elaborate options. In the code, "BEC" refers
  to these inputs.

## Citation

```bibtex
@unpublished{imtiaz2026secrank,
  title  = {{SecRank}: Formal Ranking and Refinement of Security Assertions for {RISC-V} Processors},
  author = {Imtiaz, Sharjeel and Reinsalu, Uljana and Di Natale, Giorgio and Ghasempouri, Tara},
  year   = {2026},
  note   = {Under submission}
}
```

## License

This repository is licensed under the Apache License 2.0 (`LICENSE`). The Ibex RTL under
`rtl/ibex/original/` is from lowRISC (commit `0a13971f31`) and is also Apache-2.0; the Trojan
files under `rtl/ibex/trojaned_security_modules/` are derived from it.
