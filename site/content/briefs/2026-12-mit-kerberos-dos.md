---
brief_id: brief-2026-12-11-mit-kerberos-dos
event_id: brief-2026-12-11-mit-kerberos-dos
revision: 2
activity_at: "2026-12-15T20:44:09Z"
revision_history:
  - revision: 2
    at: "2026-12-15T20:44:09Z"
    checksum: sha256:5cacee28d320ee42811ccf621d65716964617819de59434729ff373b68fc030e
    summary: added coverage for krb5 (1.10 through 1.22.3)
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cpes
      - cves
      - lastmod
      - priority_score
      - priority_signals
      - qa_status
      - references
      - summary
      - title
      - ttps
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-137717
title: 'MIT krb5: KDC denial of service via stack exhaustion (CVE-2026-137717)'
slug: 2026-12-mit-kerberos-dos
description: An unauthenticated remote attacker can crash the MIT Kerberos 5 (krb5) Key Distribution Center (KDC) service by sending a maliciously crafted AS-REQ message with numerous padata elements.
date: "2026-12-11T13:03:23Z"
lastmod: "2026-12-15T20:20:32Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:mit:krb5:*:*:*:*:*:*:*:*
vendors:
  - MIT
products:
  - Kerberos
  - krb5
product_versions:
  - product: krb5
    range: 1.10 through 1.22.3
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Ein entfernter, authentisierter Angreifer kann eine Schwachstelle in MIT Kerberos ausnutzen, um einen Denial of Service Angriff durchzuführen.
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    subtechnique_id: T1499.001
    subtechnique_name: OS Exhaustion Flood
    evidence: an unauthenticated attacker can crash the KDC by exhausting its stack, by using many padata elements in an AS-REQ.
    confidence_band: high
cves:
  - id: CVE-2026-137717
    cvss: 8.6
    epss: 0.00481
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2025-0218
  - https://nvd.nist.gov/vuln/detail/CVE-2026-137717
  - https://cveawg.mitre.org/api/cve/CVE-2026-137717
action_plan:
  hunt_leads:
    - lead: Identify abnormal spikes in Kerberos service process crashes or unexpected restarts on authentication servers following authenticated sessions.
      technique_id: T1499
      data_needed:
        - Process lifecycle logs
        - System error logs
        - Kerberos service status logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, authentisierter Angreifer kann eine Schwachstelle in MIT Kerberos ausnutzen, um einen Denial of Service Angriff durchzuführen.
  mitigation_plan:
    - priority: immediate
      action: Upgrade MIT krb5 to version 1.22.4 or later.
      evidence: 'CVE-2026-137717 / krb5: fixed release 1.22.4 (affected >= 1.10, < 1.22.4)'
  gaps:
    - No specific detection rule provided; monitor for unusual KDC crash patterns or high-volume AS-REQ traffic containing excessive padata elements.
updates:
  - at: "2026-12-15T20:20:32Z"
    level: L2
    summary: added coverage for krb5 (1.10 through 1.22.3)
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-137717
---

## Overview
MIT krb5 versions 1.10 through 1.22.3 are vulnerable to a denial-of-service (DoS) condition. An unauthenticated attacker can cause the KDC service to crash by exhausting its stack through the submission of a specifically crafted AS-REQ request containing an excessive number of padata elements. This vulnerability is identified by CVE-2026-137717.

## Impact
Successful exploitation results in the crash of the KDC service, leading to an availability impact on the Kerberos authentication environment. The attack can be performed remotely by an unauthenticated attacker.

## Recommendation
- Upgrade to MIT krb5 version 1.22.4 or later to address CVE-2026-137717.
- If an immediate upgrade is not feasible, restrict access to the KDC service to known, trusted network segments to mitigate the risk of unauthenticated remote exploitation.
