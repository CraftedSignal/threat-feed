---
brief_id: brief-2026-12-09-adtran-smartos
event_id: brief-2026-12-09-adtran-smartos
revision: 1
activity_at: "2026-12-09T13:40:47Z"
title: Adtran SmartOS hardcoded credentials and Netdata information disclosure (CVE-2026-146816, CVE-2026-146817)
slug: 2026-12-adtran-smartos
description: Adtran SmartOS contains a hardcoded SSH root credential (CVE-2026-146816) and a missing authorization flaw in the Netdata service (CVE-2026-146817), both resolved in version 26.11.4.1.
date: "2026-12-09T13:40:47Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:adtran:smartos:*:*:*:*:*:*:*:*
vendors:
  - Adtran
products:
  - SmartOS
product_versions:
  - product: SmartOS
    range: < 26.11.4.1
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1078
    technique_name: Valid Accounts
    subtechnique_id: T1078.004
    subtechnique_name: Cloud Accounts
    evidence: An attacker with network-adjacent access who is in possession of the corresponding private key can log in over SSH as root.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1552
    technique_name: Unsecured Credentials
    subtechnique_id: T1552.004
    subtechnique_name: Private Keys
    evidence: Adtran SmartOS contains a hardcoded SSH key for the root account.
    confidence_band: high
cves:
  - id: CVE-2026-146816
    cvss: 8.8
    kev_status: "false"
  - id: CVE-2026-146817
    cvss: 4.3
    kev_status: "false"
references:
  - https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/IT/white/2026/va-26-342-01.json
  - https://cveawg.mitre.org/api/cve/CVE-2026-146816
  - https://cveawg.mitre.org/api/cve/CVE-2026-146817
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Upgrade Adtran SmartOS to version 26.11.4.1 or later on all managed devices.
      owner: IT Operations
      due: 48h
      evidence: Fixed in 26.11.4.1.
    - action: Identify and isolate SmartOS devices with network-adjacent exposure to untrusted segments.
      owner: SOC
      due: 24h
      evidence: An attacker with network-adjacent access who is in possession of the corresponding private key can log in over SSH as root.
  hunt_leads:
    - lead: Hunt for unauthorized SSH sessions to Adtran SmartOS devices from network-adjacent segments.
      technique_id: T1078
      data_needed:
        - SSH server logs
        - Network flow data
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An attacker with network-adjacent access who is in possession of the corresponding private key can log in over SSH as root.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to 26.11.4.1.
      owner: IT Operations
      addresses: CVE-2026-146816, CVE-2026-146817
      evidence: Fixed in 26.11.4.1.
---

## Overview
Adtran SmartOS is affected by two vulnerabilities: a hardcoded SSH key for the root account, allowing network-adjacent attackers to log in as root if they possess the corresponding private key (CVE-2026-146816); and a missing authorization vulnerability in the Netdata monitoring service that permits unauthenticated attackers to read performance metadata (CVE-2026-146817). Both issues were fixed in SmartOS version 26.11.4.1.

## Impact
Successful exploitation of CVE-2026-146816 allows for full administrative access to the affected device. Exploitation of CVE-2026-146817 exposes potentially sensitive device performance metadata.

## Recommendation
Upgrade Adtran SmartOS to version 26.11.4.1 or later to remediate both vulnerabilities. Organizations should restrict network-adjacent access to SmartOS devices to mitigate the risk of exploitation for both issues.
