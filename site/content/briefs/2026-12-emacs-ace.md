---
brief_id: brief-2026-12-22-emacs-ace
event_id: brief-2026-12-22-emacs-ace
revision: 2
activity_at: "2026-12-22T18:32:57Z"
revision_history:
  - revision: 2
    at: "2026-12-23T14:46:43Z"
    checksum: sha256:8118f34cf602865eb3e0444f464d7a8f01a8f8d0ea78964dd7a85a6b7b8a7c12
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Emacs: SES mode arbitrary code execution (CVE-2026-155801)'
slug: 2026-12-emacs-ace
description: A flaw in the Simple Emacs Spreadsheet (SES) mode allows arbitrary code execution when opening a specially crafted spreadsheet file.
date: "2026-12-22T18:32:57Z"
lastmod: "2026-12-23T13:56:08Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: D
  credibility: "3"
  rating: D3
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:gnu:emacs:*:*:*:*:*:*:*:*
vendors:
  - Red Hat
products:
  - Emacs
  - Red Hat Enterprise Linux 10
  - Red Hat Enterprise Linux 6
  - Red Hat Enterprise Linux 7
  - Red Hat Enterprise Linux 8
  - Red Hat Enterprise Linux 9
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1204
    technique_name: User Execution
    subtechnique_id: T1204.002
    subtechnique_name: Malicious File
    evidence: An attacker could trick a user into opening a specially crafted spreadsheet file, resulting in arbitrary code execution with the privileges of the victim user.
    confidence_band: high
cves:
  - id: CVE-2026-149590
    epss: 0.00389
    kev_status: "false"
  - id: CVE-2026-155801
    kev_status: "false"
  - id: CVE-2026-155802
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/1278
  - https://nvd.nist.gov/vuln/detail/CVE-2026-155801
  - https://cveawg.mitre.org/api/cve/CVE-2026-155801
action_plan:
  hunt_leads:
    - lead: Identify child processes spawned by the Emacs editor process initiated by a user session, specifically looking for instances where Emacs invokes shells or interpreters after opening a file.
      technique_id: T1204
      data_needed:
        - Process creation logs
        - Process lineage/parent-child relationship
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An attacker could trick a user into opening a specially crafted spreadsheet file, resulting in arbitrary code execution with the privileges of the victim user.
updates:
  - at: "2026-12-23T13:56:08Z"
    level: L1
    summary: added coverage for Red Hat Enterprise Linux 10 +4 products
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-155801
---

## Overview

A vulnerability exists in the Simple Emacs Spreadsheet (SES) mode of Emacs (CVE-2026-155801). The issue stems from improper input validation when processing non-standard cell names within spreadsheet files. Red Hat has assigned this vulnerability a severity rating of Important.

## Impact

An attacker can trick a user into opening a specially crafted spreadsheet file, resulting in arbitrary code execution with the privileges of the victim user. This vulnerability requires user interaction.

## Recommendation

Remediation information is currently unknown; verify the installed package versions against vendor guidance for the specific distribution.
