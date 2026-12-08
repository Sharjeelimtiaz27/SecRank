"""RESULTS.md must equal what metrics/analysis/report.py writes from the current result files.

    python -m unittest tests.test_results_md -v
"""
import os
import unittest

from metrics.analysis import report

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ResultsMd(unittest.TestCase):
    def test_up_to_date(self):
        with open(os.path.join(ROOT, "RESULTS.md"), encoding="utf-8") as fh:
            shipped = fh.read().replace("\r\n", "\n")
        self.assertEqual(shipped, report.render(),
                         "RESULTS.md is stale; run: python -m metrics.analysis.report")


if __name__ == "__main__":
    unittest.main()
