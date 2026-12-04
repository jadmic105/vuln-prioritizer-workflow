import json
import unittest
from datetime import date
from pathlib import Path

from vuln_prioritizer import Policy, Prioritizer, load_epss, load_kev, to_jira_fields

FIX = Path(__file__).parent / "fixtures"


def load(name):
    return json.loads((FIX / name).read_text())


class PrioritizerTests(unittest.TestCase):
    def setUp(self):
        self.p = Prioritizer(kev=load_kev(load("kev.json")),
                             epss=load_epss([], load("epss.json")))
        self.by_cve = {r.cve: r for r in self.p.prioritize(load("findings.json"))}

    def test_kev_on_exposed_asset_is_p1(self):
        self.assertEqual(self.by_cve["CVE-2024-3400"].tier, "P1")
        self.assertIn("cisa-kev", self.by_cve["CVE-2024-3400"].jira_labels)

    def test_exposure_and_epss_beat_raw_cvss(self):
        # CVSS 6.5 internet + high EPSS outranks CVSS 9.1 internal + low EPSS
        self.assertGreater(self.by_cve["CVE-2025-22222"].score,
                           self.by_cve["CVE-2025-11111"].score)

    def test_isolated_low_risk_is_p4(self):
        self.assertEqual(self.by_cve["CVE-2024-33333"].tier, "P4")

    def test_kev_due_date_caps_sla(self):
        self.assertEqual(self.by_cve["CVE-2024-3400"].due_date, "2026-12-05")

    def test_old_kev_due_date_ignored(self):
        # MOVEit KEV due date (2023) is before detection, so internal P1 SLA applies
        self.assertEqual(self.by_cve["CVE-2023-34362"].due_date, "2026-12-05")

    def test_missing_exploit_data_is_neutral(self):
        p = Prioritizer(kev={}, epss={})
        r = p.score_one({"cve": "CVE-2099-0001", "cvss": 5.0}, today=date(2026, 12, 4))
        self.assertTrue(any("No KEV/EPSS" in x for x in r.rationale))

    def test_results_sorted_by_score(self):
        scores = [r.score for r in self.p.prioritize(load("findings.json"))]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_jira_fields(self):
        f = to_jira_fields(self.by_cve["CVE-2024-3400"])
        self.assertEqual(f["priority"], {"name": "Highest"})
        self.assertEqual(f["duedate"], "2026-12-05")

    def test_policy_weights_sum_to_100(self):
        p = Policy()
        self.assertEqual(p.w_severity + p.w_exploit + p.w_exposure + p.w_criticality, 100)


if __name__ == "__main__":
    unittest.main()
