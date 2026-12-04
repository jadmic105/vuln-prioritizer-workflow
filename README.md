# vuln-prioritizer

Risk-based prioritization for vulnerability remediation tickets. Each finding is weighted against external threat intelligence (**CISA KEV**, **FIRST EPSS**) plus asset **exposure** and **criticality**, then assigned a priority tier, Jira priority, and SLA due date.

Built to sit between a Qualys scan export and Jira ticket creation.

## How scoring works

| Component | Weight | Input |
|---|---|---|
| Exploitability | 40 | CISA KEV = max; otherwise EPSS probability (>=10% approaches max); unknown = neutral |
| Exposure | 25 | `internet` 1.0 · `dmz` 0.75 · `internal` 0.4 · `isolated` 0.1 |
| Severity | 25 | CVSS base score (falls back to Qualys severity 1-5) |
| Criticality | 10 | `critical` · `high` · `medium` · `low` |

**Overrides:** KEV on an internet/DMZ asset -> P1 minimum. Any KEV, or high EPSS on an internet asset -> P2 minimum.

| Score | Tier | Jira priority | SLA |
|---|---|---|---|
| >= 80 | P1 | Highest | 7 days |
| 60-79 | P2 | High | 30 days |
| 40-59 | P3 | Medium | 60 days |
| < 40 | P4 | Low | 120 days |

The SLA clock starts at `first_detected`. The CISA KEV due date caps it when that deadline is later than detection and sooner than the internal SLA.

All weights, tiers and SLAs live in the `Policy` dataclass. Tune them to your internal standard.

## Input format

```json
[
  {"id": "Q-1001", "cve": "CVE-2024-3400", "cvss": 10.0,
   "asset": "fw-edge-02", "exposure": "dmz", "criticality": "high",
   "first_detected": "2026-12-01"}
]
```
`qualys_severity` (1-5) can replace `cvss`.

## Usage

```bash
# Live feeds (CISA KEV + FIRST EPSS)
python vuln_prioritizer.py findings.json --out results.json

# Offline, with local copies of the feeds
python vuln_prioritizer.py findings.json --kev kev.json --epss epss.json
```

As a library:
```python
from vuln_prioritizer import Prioritizer, to_jira_fields

for r in Prioritizer().prioritize(findings):
    fields = to_jira_fields(r)   # priority, duedate, labels, rationale text
```

## Tests

```bash
python -m unittest discover -s tests -v
```
The tests use saved fixtures and make no network calls. CI runs them on every push and pull request.

## Data sources

- CISA Known Exploited Vulnerabilities catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- FIRST EPSS API: https://api.first.org/data/v1/epss (public, no key; up to 100 CVEs per request)
