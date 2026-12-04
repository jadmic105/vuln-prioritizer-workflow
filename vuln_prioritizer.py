"""
vuln_prioritizer.py - Risk-based vulnerability prioritization for ticketing.

Weights each finding using:
  * Severity      - CVSS base score (falls back to Qualys severity 1-5)
  * Exploitability- CISA KEV (known exploited) + FIRST EPSS (probability of exploitation)
  * Exposure      - where the asset sits (internet-facing, DMZ, internal, isolated)
  * Criticality   - business importance of the asset

Produces a 0-100 risk score, a priority tier (P1-P4), a Jira priority name,
an SLA due date (capped by the CISA KEV due date when present), and a
human-readable rationale for the ticket body.

Stdlib only (urllib), so it runs on Cloud Run with no extra dependencies.

Usage as a library (inside the Qualys -> Jira job):
    from vuln_prioritizer import Prioritizer
    p = Prioritizer()                       # fetches KEV + EPSS on demand
    results = p.prioritize(findings)        # list[dict] -> list[PriorityResult]

Usage from the CLI:
    python vuln_prioritizer.py findings.json [--kev kev.json] [--epss epss.json]
"""

from __future__ import annotations

import argparse
import json
import logging
import urllib.request
from dataclasses import dataclass, field, asdict
from datetime import date, datetime, timedelta
from typing import Iterable

log = logging.getLogger("vuln_prioritizer")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_BATCH = 100  # FIRST API accepts up to 100 CVEs per request


# --------------------------------------------------------------------------- #
# Policy - tune these to your internal standard
# --------------------------------------------------------------------------- #
@dataclass
class Policy:
    # Component weights (must sum to 100)
    w_severity: float = 25
    w_exploit: float = 40
    w_exposure: float = 25
    w_criticality: float = 10

    # Exposure tier -> factor 0..1
    exposure: dict = field(default_factory=lambda: {
        "internet": 1.0,   # publicly reachable
        "dmz": 0.75,
        "internal": 0.4,
        "isolated": 0.1,   # air-gapped / segmented lab
    })

    # Asset criticality -> factor 0..1
    criticality: dict = field(default_factory=lambda: {
        "critical": 1.0,   # crown jewels, payment, identity
        "high": 0.75,
        "medium": 0.5,
        "low": 0.25,
    })

    # Tier thresholds on the 0-100 score: (min_score, tier, jira_priority, sla_days)
    tiers: list = field(default_factory=lambda: [
        (80, "P1", "Highest", 7),
        (60, "P2", "High", 30),
        (40, "P3", "Medium", 60),
        (0,  "P4", "Low", 120),
    ])

    # EPSS probability at/above which a CVE counts as "likely exploited"
    epss_hot: float = 0.10
    # Use the CISA KEV due date as an SLA ceiling when it is sooner
    honor_kev_due_date: bool = True


# --------------------------------------------------------------------------- #
# External sources
# --------------------------------------------------------------------------- #
def _get_json(url: str, timeout: int = 30) -> dict:
    req = urllib.request.Request(url, headers={"Accept": "application/json",
                                               "User-Agent": "vuln-prioritizer/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def load_kev(raw: dict | None = None) -> dict[str, dict]:
    """Return {CVE: {due_date, ransomware}} from the CISA KEV catalog."""
    raw = raw if raw is not None else _get_json(KEV_URL)
    kev = {}
    for v in raw.get("vulnerabilities", []):
        kev[v["cveID"].upper()] = {
            "due_date": v.get("dueDate"),
            "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
            "name": v.get("vulnerabilityName"),
        }
    log.info("Loaded %d KEV entries", len(kev))
    return kev


def load_epss(cves: Iterable[str], raw: dict | None = None) -> dict[str, dict]:
    """Return {CVE: {epss, percentile}}. Batches API calls 100 CVEs at a time."""
    if raw is not None:
        rows = raw.get("data", [])
    else:
        rows, cves = [], sorted({c.upper() for c in cves if c})
        for i in range(0, len(cves), EPSS_BATCH):
            chunk = ",".join(cves[i:i + EPSS_BATCH])
            rows += _get_json(f"{EPSS_URL}?cve={chunk}").get("data", [])
    return {r["cve"].upper(): {"epss": float(r["epss"]),
                               "percentile": float(r["percentile"])} for r in rows}


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #
@dataclass
class PriorityResult:
    finding_id: str
    cve: str
    asset: str
    score: float
    tier: str
    jira_priority: str
    sla_days: int
    due_date: str
    kev: bool
    epss: float | None
    exposure: str
    rationale: list[str]
    jira_labels: list[str]


QUALYS_SEV_TO_CVSS = {5: 9.5, 4: 7.5, 3: 5.5, 2: 3.5, 1: 1.0}


class Prioritizer:
    def __init__(self, policy: Policy | None = None,
                 kev: dict | None = None, epss: dict | None = None):
        self.policy = policy or Policy()
        self._kev = kev
        self._epss = epss or {}

    # -- enrichment -------------------------------------------------------- #
    def _ensure_sources(self, findings: list[dict]) -> None:
        if self._kev is None:
            try:
                self._kev = load_kev()
            except Exception as e:  # fail open, but loudly
                log.error("KEV fetch failed, scoring without KEV: %s", e)
                self._kev = {}
        missing = {f.get("cve", "").upper() for f in findings} - set(self._epss) - {""}
        if missing:
            try:
                self._epss.update(load_epss(missing))
            except Exception as e:
                log.error("EPSS fetch failed, scoring without EPSS: %s", e)

    # -- per-finding logic ------------------------------------------------- #
    def score_one(self, f: dict, today: date | None = None) -> PriorityResult:
        p, why = self.policy, []
        today = today or date.today()
        cve = (f.get("cve") or "").upper()

        # 1. Severity
        cvss = f.get("cvss")
        if cvss is None:
            cvss = QUALYS_SEV_TO_CVSS.get(int(f.get("qualys_severity", 3)), 5.5)
            why.append(f"Severity from Qualys level {f.get('qualys_severity', 3)} (~CVSS {cvss})")
        else:
            why.append(f"CVSS {cvss}")
        sev = min(float(cvss), 10.0) / 10.0

        # 2. Exploitability: KEV dominates, EPSS otherwise
        kev = self._kev.get(cve) if self._kev else None
        epss = self._epss.get(cve, {}).get("epss")
        if kev:
            exploit = 1.0
            why.append("In CISA KEV (actively exploited)"
                       + ("; used in ransomware campaigns" if kev["ransomware"] else ""))
        elif epss is not None:
            # Scale so EPSS >= epss_hot approaches 1.0; low EPSS stays low.
            exploit = min(1.0, (epss / p.epss_hot) ** 0.5) if epss < p.epss_hot else 0.9 + 0.1 * epss
            why.append(f"EPSS {epss:.1%} chance of exploitation in 30 days")
        else:
            exploit = 0.3  # unknown - don't zero it out
            why.append("No KEV/EPSS data (neutral exploit weight)")

        # 3. Exposure
        exp_tier = f.get("exposure", "internal").lower()
        exposure = p.exposure.get(exp_tier, 0.4)
        why.append(f"Asset exposure: {exp_tier}")

        # 4. Criticality
        crit_tier = f.get("criticality", "medium").lower()
        crit = p.criticality.get(crit_tier, 0.5)
        why.append(f"Asset criticality: {crit_tier}")

        score = round(p.w_severity * sev + p.w_exploit * exploit
                      + p.w_exposure * exposure + p.w_criticality * crit, 1)

        # Guardrails: known-exploited + reachable never drops below P1/P2
        floor = None
        if kev and exp_tier in ("internet", "dmz"):
            floor = 80
            why.append("Override: KEV on an exposed asset -> P1 minimum")
        elif kev or (epss is not None and epss >= p.epss_hot and exp_tier == "internet"):
            floor = 60
            why.append("Override: exploited/likely-exploited -> P2 minimum")
        if floor and score < floor:
            score = float(floor)

        tier, jira_pri, sla = next((t, j, d) for m, t, j, d in p.tiers if score >= m)

        # SLA clock starts at first detection
        start = _parse_date(f.get("first_detected")) or today
        due = start + timedelta(days=sla)
        if p.honor_kev_due_date and kev and kev.get("due_date"):
            kev_due = _parse_date(kev["due_date"])
            # Only cap if the KEV deadline is still ahead of detection; old KEV
            # entries (e.g. 2023 deadlines) would otherwise be "breached" on day 0.
            if kev_due and start <= kev_due < due:
                due = kev_due
                why.append(f"Due date capped by CISA KEV due date {kev_due}")
        if due < today:
            why.append("SLA already breached at ticket creation")

        labels = [f"risk-{tier.lower()}", f"exposure-{exp_tier}"]
        if kev:
            labels.append("cisa-kev")
        if epss is not None and epss >= p.epss_hot:
            labels.append("epss-high")

        return PriorityResult(
            finding_id=str(f.get("id", "")), cve=cve, asset=f.get("asset", ""),
            score=score, tier=tier, jira_priority=jira_pri, sla_days=sla,
            due_date=due.isoformat(), kev=bool(kev), epss=epss,
            exposure=exp_tier, rationale=why, jira_labels=labels,
        )

    def prioritize(self, findings: list[dict]) -> list[PriorityResult]:
        self._ensure_sources(findings)
        results = [self.score_one(f) for f in findings]
        return sorted(results, key=lambda r: (-r.score, r.due_date))


def _parse_date(s) -> date | None:
    if not s:
        return None
    if isinstance(s, date):
        return s
    try:
        return datetime.fromisoformat(str(s)[:10]).date()
    except ValueError:
        return None


# --------------------------------------------------------------------------- #
# Jira helper - shape the fields your ticket creator already sends
# --------------------------------------------------------------------------- #
def to_jira_fields(r: PriorityResult) -> dict:
    body = "\n".join(f"* {line}" for line in r.rationale)
    return {
        "priority": {"name": r.jira_priority},
        "duedate": r.due_date,
        "labels": r.jira_labels,
        "description_append": (
            f"h3. Risk score {r.score}/100 ({r.tier}, SLA {r.sla_days} days)\n{body}"
        ),
    }


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main() -> None:
    ap = argparse.ArgumentParser(description="Rank vulnerability findings by risk.")
    ap.add_argument("findings", help="JSON file: list of findings")
    ap.add_argument("--kev", help="Local KEV JSON (skip download)")
    ap.add_argument("--epss", help="Local EPSS API JSON (skip download)")
    ap.add_argument("--out", help="Write results JSON here")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    findings = json.load(open(args.findings))
    kev = load_kev(json.load(open(args.kev))) if args.kev else None
    epss = load_epss([], json.load(open(args.epss))) if args.epss else None
    results = Prioritizer(kev=kev, epss=epss).prioritize(findings)

    print(f"{'Tier':<5}{'Score':>6}  {'Jira':<8}{'Due':<12}{'CVE':<17}{'Asset':<18}Exposure")
    for r in results:
        print(f"{r.tier:<5}{r.score:>6}  {r.jira_priority:<8}{r.due_date:<12}"
              f"{r.cve:<17}{r.asset:<18}{r.exposure}")
    if args.out:
        json.dump([asdict(r) for r in results], open(args.out, "w"), indent=2)


if __name__ == "__main__":
    main()
