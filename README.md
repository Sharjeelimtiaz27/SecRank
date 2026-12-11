# SecRank: Formal Ranking and Refinement of Security Assertions for RISC-V Processors

Sharjeel Imtiaz, Uljana Reinsalu, Giorgio Di Natale, Tara Ghasempouri (under submission).

![SecRank flow (Fig. 1 of the paper)](docs/secrank_flow.png)

*SecRank flow (Fig. 1 of the paper). The baseline assertions are ranked by AER and SAPC on
clean RTL, and their gaps guide specification-based refinement; the refined set of 153
security assertions is evaluated again on the 39 Trojans.*

SecRank scores each security assertion on clean RTL, before any Trojan is used, with two
formal metrics. **Assertion Evasion Resistance (AER)**: each net of the assertion's
single-cycle cone is freed with a JasperGold `stopat` (equivalent to an XOR with an
unconstrained test signal) and the assertion is proven again; AER is the share of cone nets
whose change makes it fail. **Security Assertion Path Coverage (SAPC)**: JasperGold Security
Path Verification (SPV) finds the input-to-security-signal paths; SAPC is the share of those
paths whose security signal, when freed, makes the assertion fail. The Assertion Quality Score
(AQS) is their mean. The **Gap Report** lists the cone nets that no assertion guards and the
paths that no assertion watches. Refinement then adds specification-based security assertions
in two steps: Gap-Closing assertions (step 1) and Interface assertions for the module outputs
that are still unwatched (step 2). Each added assertion is kept only if it is proven and
non-vacuous on clean RTL. SecRank is evaluated on lowRISC Ibex with 68 baseline security
assertions (from AutoTrans) and 39 hardware Trojans (generated with RV-TroGen). The AQS
ranking puts 8 detecting assertions in its top 10 and none in its bottom 10; refinement closes
94% of the gaps and raises detection from 12 to 31 of 39 Trojans. All reported numbers are in
[RESULTS.md](RESULTS.md).

## Quick start

```
python reproduce.py
```

Python 3.10 or newer, standard library only; JasperGold is not needed. The script reruns
every analysis step on the shipped JasperGold reports (`results/raw/`), rewrites the result
files under `results/` and `RESULTS.md`, and then runs the tests in `tests/`. It takes about
three minutes and ends with

```
Ran 14 tests ...
OK
all steps done; every paper number reproduced
```

`git status` is clean afterwards: the regenerated files are identical to the committed ones.

## Naming

Folder and module names use the internal stage abbreviations:

| Name in the repository | Stage in the paper |
|---|---|
| `tes` (Trojan evaluation) | Stage 2B: Trojan evaluation of the baseline |
| `aqrs` (assertion quality ranking) | Stage 3: Ranking (AER, SAPC, AQS, Gap Report) |
| `ars`, `aqrs_out` | Stage 4: Refinement (`ars/gapclose`: step 1; `aqrs_out`: step 2) |
| `aqrs_gapclose`, `aqrs_refined` | AER and SAPC measured again after step 1 and after step 2 |
| `infoflow`, `spec` | the exhaustive property library of Table IV |

## Repository layout

```
rtl/ibex/original/                   lowRISC Ibex RTL (commit 0a13971f31); see Notes
rtl/ibex/trojaned_security_modules/  the 39 Trojans, one folder per RTL module
rtl/stubs/                           no-op prim_assert used by the formal runs
assertions/
  translated/, final/, fpv/          the 68 baseline security assertions (AutoTrans)
  refined/gapclose/                  step 1: the 78 Gap-Closing assertions as written
  refined/gapclose_kept/             step 1: the 63 kept by the Clean-RTL Gate
  refined/spec/, refined/spec6/      specification properties: the 22 Interface assertions
                                     of step 2 are selected from them
  refined/aqrs/                      PMP wrapper used to measure AER and SAPC again
config/                              modules, Trojans, security signals, AER cones
inputs/bec/tcl/                      AutoTrans JasperGold scripts (elaborate options)
metrics/                             Python: TCL generators and parsers, one folder per stage
jasper/                              generated JasperGold TCL and run scripts
results/raw/                         JasperGold report files, per stage
results/                             CSV/JSON results parsed from results/raw/
tests/                               checks of every paper number and of RESULTS.md
reproduce.py                         regenerates results/ and RESULTS.md, then runs the tests
```

Folders named `variants/` hold per-Trojan copies of a bind file for the Trojan runs.

## Where to find each paper result

| Paper item | Result file | Raw reports |
|---|---|---|
| AQS ranking (Table II) | `results/analysis/ranking.json` | `results/raw/aer_coi/`, `results/raw/aqrs_sapc/`, `results/raw/tes/trigger_free/` |
| Gap Report (Table III) | `results/aqrs_out/gap_closure.csv` (`*_before`), `results/aqrs/aer_unguarded.csv`, `results/aqrs/sapc_pairs.csv` | `results/raw/aer_coi/`, `results/raw/aqrs_sapc/` |
| Trojan detection (Table IV) | `results/aqrs_out/tder.csv`, `results/aqrs_out/hit_rate.csv` | `results/raw/tes/trigger_free/`, `results/raw/ars_gapclose/`, `results/raw/ars_spec/`, `results/raw/ars_spec6/`, `results/raw/infoflow/trojan/` |
| Clean-RTL Gate (78 written, 63 kept) | `results/ars/gapclose/gate.csv` | `results/raw/ars_gapclose/gate/` |
| Step 2 selection (132 / 91 / 11 / 22) | `results/aqrs_out/gap_outputs.csv`, `results/aqrs_out/selection.csv` | `results/raw/aqrs_out_sapc/` |
| Gaps 326 -> 20, set AQS 0.71 -> 0.91 (Results text) | `results/aqrs_out/gap_closure.csv` (`total` row) | `results/raw/aqrs_gapclose_{aer,sapc}/`, `results/raw/aqrs_refined_{aer,sapc}/` |

Running example (Fig. 4), the LSU request output `data_req_o`:

- AER: no baseline assertion fails when `data_req_o` is freed: row `ma,data_req_o` of
  `results/aqrs/aer_unguarded.csv`, from `results/raw/aer_coi/ma/coi__ma__data_req_o.txt`.
- SAPC: the six input paths into `data_req_o` are all unwatched: rows `module=ma,
  signal=data_req_o` of `results/aqrs/sapc_pairs.csv`, from `results/raw/aqrs_sapc/ma/`.
- Step 2 selects `spec_P_lsu_issue` and `spec_P_obi_hold` for it (`results/aqrs_out/selection.csv`;
  SVA in `assertions/refined/spec/ibex_load_store_unit__spec.sv`).
- The LSU DoS Trojan is missed by the baseline
  (`results/raw/tes/trigger_free/ma/ibex_load_store_unit_trojan_DoS_results.txt`) and caught by
  both Interface assertions
  (`results/raw/ars_spec/ibex_load_store_unit/ibex_load_store_unit_trojan_DoS_results.txt`).

## Rerunning the JasperGold stages

Only needed to regenerate `results/raw/`. Requires Cadence JasperGold 2024.06 with the FPV and
SPV apps and a licence, on Linux with bash. Every run goes through `bash jasper/run_jg.sh
<stage> <module> <run_name> <tcl>`, which calls `jg -batch` (override with `JG_BIN`) from the
repository root and writes the report under `results/raw/<stage>/...`. The committed TCL under
`jasper/` is what the generators write, so a generator only needs rerunning after a change.
After the runs, `python reproduce.py` parses the new reports.

| Stage | Generator | Run | Raw reports |
|---|---|---|---|
| Fail wires (needed by SAPC) | `python -m metrics.common.checkers` | - | `build/checkers/` |
| Stage 2B: Trojan evaluation, trigger-free | `python -m metrics.analysis.tes_gen` | `bash jasper/tes/run_tes.sh clean` and `... trigger_free` | `results/raw/tes/{clean,trigger_free}/<m>/` |
| Stage 3: AER cone extraction | `jasper/aer/cone_bfs.tcl` | `bash jasper/run_jg.sh aqrs_aer cone cone_bfs jasper/aer/cone_bfs.tcl` | `results/raw/aqrs_aer/cone4/` |
| Stage 3: AER (one run per cone net) | `python -m metrics.aer.gen_coi --config config/aer_coi_initial.json`, then `... --config config/aer_coi.json --baseline config/aer_coi_initial.json --runner jasper/aer_coi/run_aer_coi_new.sh` | `bash jasper/aer_coi/run_aer_coi.sh`, `bash jasper/aer_coi/run_aer_coi_new.sh` | `results/raw/aer_coi/<m>/` |
| Stage 3: SAPC | `python -m metrics.sapc.gen_sapc smoke` / `runs` | `bash jasper/sapc/run_sapc.sh smoke`, then `runs` | `results/raw/aqrs_sapc/<m>/` |
| Stage 4, step 1: Gap-Closing, gate and Trojans | `python -m metrics.ars.gapclose gen` | `bash jasper/ars/gapclose/run_gates.sh`, `bash jasper/ars/gapclose/run_all.sh` | `results/raw/ars_gapclose/` |
| Specification properties, gate and Trojans | `python -m metrics.ars.specprops gen` (and with `SPEC_ROUND=6`) | `bash jasper/ars/spec/run_gates.sh`, `bash jasper/ars/spec/run_spec.sh` (same under `spec6/`) | `results/raw/ars_spec/`, `results/raw/ars_spec6/` |
| Stage 4, step 2: SPV over module outputs | `python -m metrics.aqrs_out.gen` | `bash jasper/aqrs_out/run_all.sh` | `results/raw/aqrs_out_sapc/<m>/` |
| Exhaustive library: information-flow rules | `python -m metrics.ars.infoflow clean`, later `... trojan` | `bash jasper/ars/infoflow/run_clean.sh`, `bash jasper/ars/infoflow/run_trojan.sh` | `results/raw/infoflow/` |
| AER and SAPC after refinement | `python -m metrics.aqrs_gapclose.gen`, `python -m metrics.aqrs_refined.gen` | `bash jasper/aqrs_gapclose/run_all.sh`, `bash jasper/aqrs_refined/run_all.sh` | `results/raw/aqrs_gapclose_{aer,sapc}/`, `results/raw/aqrs_refined_{aer,sapc}/` |

The first AER sweep (`jasper/aer_coi/run_aer_coi.sh`) also freed 23 primary inputs (`*_i`);
freeing an input is a no-op, so `metrics.aer.score` leaves them out of every denominator and
`metrics.aer.gen_coi` now skips them. The SAPC run scripts are generated into `build/sapc/`
(git-ignored).

## Notes

- **Trigger-free evaluation.** Every Trojan run cuts the Trojan's activation signal with
  `stopat trojan_active`, so the solver may activate the payload in any cycle. Detection thus
  measures whether an assertion can observe the payload, independent of how rare the trigger is.
- **Raw reports.** `results/raw/` holds the JasperGold `report -results` text files, with the
  host, user and path header lines removed. The JasperGold `.log` files are not included: they
  carry the vendor's confidential-use notice.
- **Recorded inputs.** The step 1 targets (`results/gapclose/targets.csv`) were drawn from an
  earlier AER gap list, `results/aqrs/aer_coi_unguarded_v2.csv`, computed before a cone-name
  correction; both files are kept as recorded, and the reported AER gaps use the corrected list
  `results/aqrs/aer_unguarded.csv`.
- **Ibex RTL.** `rtl/ibex/original/` is lowRISC Ibex commit `0a13971f31`; it differs from that
  commit only in `ibex_cs_registers.sv` and `ibex_csr.sv`, where the `prim_assert.sv` include is
  disabled. `rtl/stubs/prim_assert.sv` provides no-op assertion macros for the other files.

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
