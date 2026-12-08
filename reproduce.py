"""Regenerate the result files from the shipped JasperGold reports, then check the paper's numbers.

Run from anywhere (Python 3.10+, standard library only; JasperGold is not needed):

    python reproduce.py

Each step runs as its own process, in order, from the repository root; the run stops at the
first failing step.  The last step writes RESULTS.md from the result files
(metrics.analysis.report); then tests/test_paper_numbers.py asserts every number reported in the
paper against the regenerated files and tests/test_results_md.py checks that RESULTS.md is current.

Two files under results/ are recorded inputs that no step writes:
  results/aqrs/aer_coi_unguarded_v2.csv  the AER gap list from which the gap-closing targets and
      the gap-directed selection were drawn, computed before a cone-name correction (the
      corrected list is results/aqrs/aer_unguarded.csv, written by metrics.aer.score).
  results/gapclose/targets.csv           the gap-closing targets; their producer
      (metrics.ars.gapclose_targets) also needs a spec AER closure file that is not shipped.
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))

# (module, arguments, extra environment)
STEPS = [
    ("metrics.common.checkers", [], {}),
    ("metrics.analysis.tes_parse", ["--mode", "trigger_free"], {}),
    ("metrics.sapc.calib", [], {}),
    ("metrics.sapc.compute_sapc", [], {}),
    ("metrics.aer.cones_to_json", [], {}),
    ("metrics.aer.score", [], {}),
    ("metrics.ars.infoflow", ["clean"], {}),
    ("metrics.ars.infoflow", ["trojan"], {}),
    ("metrics.ars.infoflow", ["analyze"], {}),
    ("metrics.ars.specprops", ["analyze"], {}),
    ("metrics.ars.specprops", ["analyze"], {"SPEC_ROUND": "6"}),
    ("metrics.ars.gapdir", [], {}),
    ("metrics.ars.gapclose", ["analyze"], {}),
    ("metrics.aqrs_out.analyze", [], {}),
    ("metrics.aqrs_out.hit_rate", [], {}),
    ("metrics.aqrs_out.gap_closure", [], {}),
    ("metrics.analysis.ranking", [], {}),
    ("metrics.analysis.report", [], {}),
]

OUTPUT_DIRS = ["results/analysis"]


def run(cmd, env_extra, label):
    env = dict(os.environ)
    env.update(env_extra)
    print("==> %s" % label, flush=True)
    rc = subprocess.run(cmd, cwd=ROOT, env=env).returncode
    if rc != 0:
        print("FAILED (exit %d): %s" % (rc, label), file=sys.stderr)
        sys.exit(rc)


def main():
    for d in OUTPUT_DIRS:
        os.makedirs(os.path.join(ROOT, *d.split("/")), exist_ok=True)
    for i, (module, args, env_extra) in enumerate(STEPS, 1):
        prefix = " ".join("%s=%s" % kv for kv in env_extra.items())
        label = "[%d/%d] %s" % (i, len(STEPS), " ".join(filter(None, [prefix, "python -m", module] + args)))
        run([sys.executable, "-m", module] + args, env_extra, label)
    run([sys.executable, "-m", "unittest", "-v", "tests.test_paper_numbers", "tests.test_results_md"], {},
        "[check] python -m unittest tests.test_paper_numbers tests.test_results_md")
    print("all steps done; every paper number reproduced")


if __name__ == "__main__":
    main()
