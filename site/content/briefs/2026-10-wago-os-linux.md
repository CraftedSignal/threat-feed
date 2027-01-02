---
brief_id: brief-2026-10-20-wago-os-linux
event_id: brief-2026-10-20-wago-os-linux
revision: 3
activity_at: "2027-01-02T07:44:40Z"
revision_history:
  - revision: 2
    at: "2027-01-02T07:44:40Z"
    checksum: sha256:77de72e265ef666912bbe02c3b08f8aa332b051767f2cad959661a55c69cd1ea
    summary: added coverage for 0751-9x01 (< 4.10.0) +10 products
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cves
      - lastmod
      - priority_signals
      - references
      - summary
      - title
      - ttps
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-88850
  - revision: 3
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:06ae29dcbfe0db3a7ec3422d8957c1a0aa75bb031943d61a5fbd755f3053661f
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: WAGO Web-Based Management Authorization Bypass (CVE-2026-88850)
slug: 2026-10-wago-os-linux
description: A vulnerability in the Web-Based Management authorization model of multiple WAGO devices allows low-privileged remote attackers to modify root-owned PROFIBUS parameters.
date: "2026-10-20T17:31:34Z"
lastmod: "2027-01-02T07:44:06Z"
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
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - ics
  - scada
  - vulnerability
  - command-injection
vendors:
  - WAGO
products:
  - 0750-811x-xxxx-xxxx
  - 0750-821x-xxx-xxx
  - 0751-9x01
  - 0752-8303-8000-0002
  - 0762-340x
  - 0762-420x-8000-000x
  - 0762-430x-8000-000x
  - 0762-520x-8000-000x
  - 0762-530x-8000-000x
  - 0762-620x-8000-000x
  - 0762-630x-8000-000x
  - CC100
  - Edge Controller
  - PFC100 G2
  - PFC200 G2
  - TP600
  - WP400
product_versions:
  - product: 0750-811x-xxxx-xxxx
    range: < 4.10.0
  - product: 0750-821x-xxx-xxx
    range: < 4.10.0
  - product: 0751-9x01
    range: < 4.10.0
  - product: 0752-8303-8000-0002
    range: < 4.10.0
  - product: 0762-340x
    range: < 4.10.0
  - product: 0762-420x-8000-000x
    range: < 4.10.0
  - product: 0762-430x-8000-000x
    range: < 4.10.0
  - product: 0762-520x-8000-000x
    range: < 4.10.0
  - product: 0762-530x-8000-000x
    range: < 4.10.0
  - product: 0762-620x-8000-000x
    range: < 4.10.0
  - product: 0762-630x-8000-000x
    range: < 4.10.0
  - product: CC100
    range: < 4.10.0
  - product: Edge Controller
    range: < 4.10.0
  - product: PFC100 G2
    range: < 4.10.0
  - product: PFC200 G2
    range: < 4.10.0
  - product: TP600
    range: < 4.10.0
  - product: WP400
    range: < 4.10.0
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1078
    technique_name: Valid Accounts
    evidence: authenticated low-privileged user to bypass intended privilege boundaries.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059.004
    technique_name: Unix Shell
    evidence: allows a low-privileged remote attacker to inject shell commands into routing parameters.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: processed by a privileged root helper script.
    confidence_band: high
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: A low-privileged remote attacker can abuse an exposed configuration function to modify root-owned PROFIBUS parameters, including device addressing and SSA settings.
    confidence_band: high
cves:
  - id: CVE-2026-80466
    epss: 0.01196
    kev_status: "false"
  - id: CVE-2026-88850
    epss: 0.01175
    kev_status: "false"
references:
  - https://www.cisa.gov/news-events/ics-advisories/icsa-26-293-02
  - https://www.wago.com/de/d/15739#versions
  - https://nvd.nist.gov/vuln/detail/CVE-2026-88850
  - https://cveawg.mitre.org/api/cve/CVE-2026-88850
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
    - OT Security Team
    - Network Administrators
  immediate_actions:
    - action: Upgrade all WAGO controller firmware to version 4.10.0 or higher
      owner: IT Operations
      due: 72h
      evidence: Mitigation recommendation from CISA/WAGO
    - action: Upgrade affected WAGO products (0751-9x01, 0750-811x-xxxx-xxxx, 0750-821x-xxx-xxx, 0762-420x-8000-000x, 0762-430x-8000-000x, 0762-520x-8000-000x, 0762-530x-8000-000x, 0762-620x-8000-000x, 0762-630x-8000-000x, 0752-8303-8000-0002, 0762-340x) to version 4.10.0 or later.
      owner: OT Security Team
      evidence: Fixed release 4.10.0 derived from affected version bounds.
    - action: Restrict network access to the Web-Based Management interface on vulnerable WAGO controllers to prevent remote exploitation.
      owner: Network Administrators
      evidence: Vulnerability allows a low-privileged remote attacker to abuse an exposed configuration function via WBM.
  hunt_leads:
    - lead: Hunt for unauthorized or unusual administrative configuration changes made to PROFIBUS parameters and device settings within WAGO Web-Based Management audit logs.
      technique_id: T1190
      data_needed:
        - WBM access logs
        - Device configuration audit logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: A low-privileged remote attacker can abuse an exposed configuration function to modify root-owned PROFIBUS parameters, including device addressing and SSA settings.
  mitigation_plan:
    - priority: immediate
      action: Implement network segmentation and VPN access for WBM interfaces
      owner: IT Operations
      addresses: CVE-2026-80466
      evidence: Security manual recommendations from vendor
    - priority: immediate
      action: Upgrade WAGO devices to version 4.10.0 or later to fix CVE-2026-88850.
      owner: OT Security Team
      addresses: CVE-2026-88850
      evidence: Exclusive upper bound indicates version 4.10.0 is the fixed release.
updates:
  - at: "2027-01-02T07:44:06Z"
    level: L1
    summary: added coverage for 0751-9x01 (< 4.10.0) +10 products
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-88850
---

## Overview

The Web-Based Management (WBM) authorization model does not properly enforce permissions for all PROFIBUS configuration operations. A low-privileged remote attacker can abuse an exposed configuration function to modify root-owned PROFIBUS parameters, including device addressing and SSA settings. This allows unauthorized changes to fieldbus-related configuration and violates the intended privilege boundaries within the management interface (CVE-2026-88850).

## Impact

Successful exploitation allows an authenticated, low-privileged remote attacker to modify root-owned PROFIBUS parameters, leading to unauthorized changes to fieldbus-related configurations and integrity impacts on affected WAGO devices.

## Recommendation

Apply the vendor patch by upgrading affected WAGO controller and HMI products to version 4.10.0 or later. Restrict network access to the Web-Based Management (WBM) interface to trusted administrative networks only.
