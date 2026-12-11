---
brief_id: brief-2026-12-09-adobe-acrobat-vulnerabilities
event_id: brief-2026-12-09-adobe-acrobat-vulnerabilities
revision: 2
activity_at: "2026-12-10T15:10:40Z"
revision_history:
  - revision: 2
    at: "2026-12-10T15:10:40Z"
    checksum: sha256:892a91f7dc3bcd2a2d25a7b344d5fdde1a8bd21879c06cf20e3417e0933947ac
    summary: added coverage for Acrobat Reader
    changed_fields:
      - action_plan
      - affected_products
      - lastmod
      - priority_signals
      - references
      - updates
    source_urls:
      - https://www.ncsc.nl/alerts/kwetsbaarheden-in-adobe-acrobat-reader-installeer-de-updates
title: 'Adobe Acrobat and Reader: Arbitrary Code Execution (APSB26-204)'
slug: 2026-12-adobe-acrobat-vulnerabilities
description: Adobe released security updates to address multiple vulnerabilities in Acrobat and Reader that may allow an attacker to execute arbitrary code when a user opens a malicious PDF file.
date: "2026-12-09T12:31:08Z"
lastmod: "2026-12-10T15:09:29Z"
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
  validation_status: Content verified against JPCERT advisory
vendors:
  - Adobe
products:
  - Acrobat Reader
  - Adobe Acrobat 2024 Classic
  - Adobe Acrobat Continuous
  - Adobe Acrobat Reader Continuous
product_versions:
  - product: Adobe Acrobat 2024 Classic
    range: <= 24.001.30429
  - product: Adobe Acrobat Continuous
    range: <= 26.003.22182
  - product: Adobe Acrobat Reader Continuous
    range: <= 26.003.22182
affected_os:
  - Windows
  - macOS
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1204
    technique_name: User Execution
    subtechnique_id: T1204.002
    subtechnique_name: Malicious File
    evidence: As a result, an attacker may execute arbitrary code by convincing a user to open contents leveraging the vulnerability.
    confidence_band: high
references:
  - https://www.jpcert.or.jp/english/at/2026/at260038.html
  - https://www.adobe.com/trust/security/products/acrobat/apsb26-204.html
  - https://www.ncsc.nl/alerts/kwetsbaarheden-in-adobe-acrobat-reader-installeer-de-updates
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Patch Adobe Acrobat and Reader to the versions specified in the remediation section
      owner: IT Operations
      due: 48h
      evidence: Adobe APSB26-204
    - action: Inventory all systems running Adobe Acrobat Reader and deploy available security updates provided by Adobe.
      owner: IT Operations
      due: 48h
      evidence: Het NCSC adviseert daarom de beschikbare beveiligingsupdates zo snel mogelijk te installeren.
  hunt_leads:
    - lead: Identify child processes spawned by Acrobat.exe or AcroRd32.exe that indicate suspicious activity, such as command shell execution, network connections, or file modifications, following user-initiated document opening.
      technique_id: T1204
      data_needed:
        - Process creation logs
        - Process lineage/parent-child relationships
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An attacker may execute arbitrary code by convincing a user to open contents leveraging the vulnerability.
    - lead: Monitor for anomalous file launches originating from Adobe Acrobat Reader processes, specifically where child processes are spawned that are inconsistent with document viewing functionality.
      data_needed:
        - Process creation events (Event ID 1 in Sysmon)
        - ParentImage and Image fields
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Als dit bestand wordt geopend, kan de aanvaller eigen programma's laten uitvoeren op de computer met dezelfde rechten als de gebruiker.
  mitigation_plan:
    - priority: immediate
      action: Upgrade to Acrobat/Reader Continuous 26.003.22210 or Classic 24.001.30529
      owner: IT Operations
      addresses: APSB26-204
      evidence: JPCERT-AT-2026-0038
updates:
  - at: "2026-12-10T15:09:29Z"
    level: L1
    summary: added coverage for Acrobat Reader
    sources:
      - ncsc-nl
    source_urls:
      - https://www.ncsc.nl/alerts/kwetsbaarheden-in-adobe-acrobat-reader-installeer-de-updates
---

## Overview
Adobe has released security advisory APSB26-204 addressing vulnerabilities in Adobe Acrobat and Adobe Acrobat Reader. These vulnerabilities may allow an attacker to execute arbitrary code by convincing a user to open a crafted PDF file.

## Impact
Successful exploitation could result in arbitrary code execution on the affected host, potentially granting an attacker the ability to perform actions with the privileges of the user running the software.

## Recommendation
- Inventory all systems running Adobe Acrobat or Adobe Acrobat Reader.
- Update Adobe Acrobat Continuous and Adobe Acrobat Reader Continuous to version 26.003.22210 or later on both Windows and macOS.
- Update Adobe Acrobat 2024 Classic to version 24.001.30529 or later on both Windows and macOS.
- Use the Help > Check for Updates menu option within the product to facilitate the update, or download the latest versions directly from the official Adobe website.
