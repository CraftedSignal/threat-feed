---
brief_id: brief-2026-12-15-siemens-tecnomatix
event_id: brief-2026-12-15-siemens-tecnomatix
revision: 1
activity_at: "2026-12-15T18:24:55Z"
title: 'Siemens Tecnomatix Plant Simulation: Integer overflow and heap-based buffer overflow (CVE-2026-121004)'
slug: 2026-12-siemens-tecnomatix
description: Siemens Tecnomatix Plant Simulation V2504 and V2606 contain an integer overflow vulnerability while parsing bitmap data in SPP model files, leading to a heap-based buffer overflow and potential arbitrary code execution.
date: "2026-12-15T18:24:55Z"
lastmod: "2027-01-02T06:31:00Z"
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
qa_status:
  verdict: pass
  validation_status: Passed automated and manual schema validation checks.
cpes:
  - cpe:2.3:a:siemens:tecnomatix_plant_simulation:v2504:*:*:*:*:*:*:*
  - cpe:2.3:a:siemens:tecnomatix_plant_simulation:v2606:*:*:*:*:*:*:*
tags:
  - vulnerability
  - integer-overflow
  - buffer-overflow
  - rce
vendors:
  - Siemens
products:
  - Tecnomatix Plant Simulation V2504
  - Tecnomatix Plant Simulation V2606
product_versions:
  - product: Tecnomatix Plant Simulation V2504
    range: < V2504.0021
  - product: Tecnomatix Plant Simulation V2606
    range: < V2606.0008
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1204
    technique_name: User Execution
    evidence: This could allow an attacker to execute arbitrary code in the context of the current process if a user is tricked into opening a malicious SPP file
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1203
    technique_name: Exploitation for Client Execution
    evidence: This could allow an attacker to execute arbitrary code in the context of the current process if a user is tricked into opening a malicious SPP file
    confidence_band: high
cves:
  - id: CVE-2026-121004
    cvss: 7.8
    epss: 0.00209
    kev_status: "false"
  - id: CVE-2026-121005
    kev_status: "false"
references:
  - https://cveawg.mitre.org/api/cve/CVE-2026-121004
  - https://cveawg.mitre.org/api/cve/CVE-2026-121005
  - https://www.cisa.gov/news-events/ics-advisories/icsa-26-349-16
  - https://nvd.nist.gov/vuln/detail/CVE-2026-121004
action_plan:
  priority: immediate_escalation
  owners:
    - Endpoint Security Team
    - Vulnerability Management
  immediate_actions:
    - action: Upgrade Siemens Tecnomatix Plant Simulation V2504 to version V2504.0021 or later
      evidence: CVE-2026-121004 fixed release for V2504 branch
    - action: Upgrade Siemens Tecnomatix Plant Simulation V2606 to version V2606.0008 or later
      evidence: CVE-2026-121004 fixed release for V2606 branch
  hunt_leads:
    - lead: Hunt for execution anomalies or child processes spawned by Tecnomatix Plant Simulation following the opening of SPP model files, indicating potential exploitation for client execution via heap-based buffer overflow.
      technique_id: T1203
      data_needed:
        - Process execution logs
        - Application telemetry for Tecnomatix Plant Simulation
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: This could allow an attacker to execute arbitrary code in the context of the current process if a user is tricked into opening a malicious SPP file
  mitigation_plan:
    - priority: immediate
      action: Apply software updates for Tecnomatix Plant Simulation across all engineering workstations.
      addresses: CVE-2026-121004
      evidence: Vulnerability fixed in V2504.0021 and V2606.0008
updates:
  - at: "2027-01-02T06:31:00Z"
    level: L1
    summary: added coverage for Tecnomatix Plant Simulation V2504 (< V2504.0021) +1 products
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-121004
---

## Overview

A vulnerability has been identified in Siemens Tecnomatix Plant Simulation V2504 (all versions prior to V2504.0021) and Tecnomatix Plant Simulation V2606 (all versions prior to V2606.0008). The affected application is vulnerable to an integer overflow while parsing bitmap data in specially crafted SPP model files, which can result in a heap-based buffer overflow. This could allow an attacker to execute arbitrary code in the context of the current process if a user is tricked into opening a malicious SPP file.

## Impact

Successful exploitation can result in a heap-based buffer overflow, allowing an attacker to execute arbitrary code in the context of the current process if a user opens a maliciously crafted SPP model file.

## Recommendation

- Upgrade Siemens Tecnomatix Plant Simulation V2504 to version V2504.0021 or later.
- Upgrade Siemens Tecnomatix Plant Simulation V2606 to version V2606.0008 or later.
- Exercise caution when opening untrusted SPP model files from external sources.
