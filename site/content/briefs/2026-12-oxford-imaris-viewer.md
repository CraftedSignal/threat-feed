---
brief_id: brief-2026-12-17-oxford-imaris-viewer
event_id: brief-2026-12-17-oxford-imaris-viewer
revision: 1
activity_at: "2026-12-17T22:46:22Z"
title: Oxford Instruments Imaris Viewer vulnerabilities (CVE-2026-155310, CVE-2026-155311)
slug: 2026-12-oxford-imaris-viewer
description: Oxford Instruments Imaris Viewer is affected by memory-related vulnerabilities that may allow information disclosure or arbitrary code execution when processing specially crafted files.
date: "2026-12-17T22:46:22Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: not_observed
source_assessment: {}
cpes:
  - cpe:2.3:a:oxford-instruments:imaris_viewer:*:*:*:*:*:*:*:*
vendors:
  - Oxford Instruments
products:
  - Imaris Viewer
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1204
    technique_name: User Execution
    evidence: An attacker could leverage this vulnerability to potentially disclose information or execute arbitrary code in the context of the current process by convincing a user to open a specially crafted file.
cves:
  - id: CVE-2026-155310
    kev_status: "false"
  - id: CVE-2026-155311
    kev_status: "false"
references:
  - https://www.cisa.gov/news-events/ics-medical-advisories/icsma-26-351-02
  - https://cveawg.mitre.org/api/cve/CVE-2026-155310
  - https://cveawg.mitre.org/api/cve/CVE-2026-155311
action_plan:
  hunt_leads:
    - lead: Identify instances where Imaris Viewer launches as a child process of a browser or email client, followed by the opening of unexpected or suspicious file paths, which may indicate the user opened a crafted file.
      technique_id: T1204
      data_needed:
        - Process creation logs
        - Command line arguments
        - Parent process information
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: An attacker could leverage this vulnerability to potentially disclose information or execute arbitrary code in the context of the current process by convincing a user to open a specially crafted file.
---

## Overview
Oxford Instruments Imaris Viewer is affected by two vulnerabilities that can be triggered when a user opens a specially crafted file.

### CVE-2026-155310
This issue involves an uninitialized pointer, which can lead to information disclosure or arbitrary code execution in the context of the current process.

### CVE-2026-155311
This issue involves a memory corruption vulnerability due to improper validation of user-supplied data, resulting in an out-of-bounds read. This can lead to information disclosure or arbitrary code execution in the context of the current process.

## Impact
Successful exploitation of these vulnerabilities may allow an attacker to disclose information or execute arbitrary code in the context of the current process.

## Recommendation
Oxford Instruments is aware of these vulnerabilities and is working on a fix. Users are encouraged to reach out directly to Oxford Instruments for support. CISA recommends minimizing network exposure for all control system devices, ensuring they are not accessible from the internet, and locating control system networks behind firewalls and isolated from business networks.
