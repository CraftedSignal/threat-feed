---
brief_id: brief-2026-12-21-proftpd-dos
event_id: brief-2026-12-21-proftpd-dos
revision: 2
activity_at: "2026-12-24T19:04:06Z"
revision_history:
  - revision: 2
    at: "2026-12-24T19:04:06Z"
    checksum: sha256:7ba0d5a5da40825ed248cdb714ffe63c05a96331a16adc5e38c369d2f205089f
    summary: added coverage for ProFTPD (<= 1.3.9g) +1 products
    changed_fields:
      - action_plan
      - affected_products
      - cpes
      - cves
      - lastmod
      - priority_score
      - priority_signals
      - references
      - ttps
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-159552
title: 'ProFTPD: Multiple Denial of Service vulnerabilities'
slug: 2026-12-proftpd-dos
description: ProFTPD contains multiple vulnerabilities that can be exploited by an unauthenticated remote attacker to trigger a Denial of Service condition.
date: "2026-12-21T13:13:10Z"
lastmod: "2026-12-24T18:57:58Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:proftpd_project:proftpd:*:*:*:*:*:*:*:*
vendors:
  - ProFTPD Project
products:
  - ProFTPD
product_versions:
  - product: ProFTPD
    range: 1.3.10rc1 through 1.3.10rc7
  - product: ProFTPD
    range: <= 1.3.9g
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in ProFTPD ausnutzen, um einen Denial of Service Angriff durchzuführen.
    confidence_band: high
cves:
  - id: CVE-2026-159552
    cvss: 7.5
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5469
  - https://nvd.nist.gov/vuln/detail/CVE-2026-159552
  - https://cveawg.mitre.org/api/cve/CVE-2026-159552
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Monitor ProFTPD logs for an unusually high volume of connection attempts or anomalous request patterns that could indicate a DoS attempt.
      data_needed:
        - proftpd.log
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in ProFTPD ausnutzen, um einen Denial of Service Angriff durchzuführen.
  mitigation_plan:
    - priority: immediate
      action: Remove BanOnEvent rules or disable the mod_ban module in ProFTPD configuration
      addresses: CVE-2026-159552
      evidence: Remove the BanOnEvent rules (or disable mod_ban) until a fixed version is installed.
  gaps:
    - No official patched release available; rely on manual patch application or configuration workarounds.
updates:
  - at: "2026-12-24T18:57:58Z"
    level: L2
    summary: added coverage for ProFTPD (<= 1.3.9g) +1 products
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-159552
---

## Overview

Multiple vulnerabilities in ProFTPD allow a remote, unauthenticated attacker to execute a Denial of Service (DoS) attack. Specific technical details regarding the affected versions and the nature of the vulnerabilities remain undisclosed in the BSI advisory.

## Recommendation

- Monitor official security channels from the ProFTPD Project for the release of patches or version updates addressing these Denial of Service vulnerabilities.
- Identify and inventory all deployed ProFTPD instances within the environment to prepare for potential patching.
- Restrict network access to ProFTPD services to trusted IP ranges to reduce the attack surface for remote, unauthenticated exploitation.
