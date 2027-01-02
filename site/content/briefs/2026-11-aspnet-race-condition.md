---
brief_id: brief-2026-11-11-aspnet-race-condition
event_id: brief-2026-11-11-aspnet-race-condition
revision: 1
activity_at: "2026-11-11T01:54:42Z"
title: 'Microsoft ASP.NET Core: Concurrent execution race condition privilege escalation (CVE-2026-114157)'
slug: 2026-11-aspnet-race-condition
description: A race condition vulnerability in ASP.NET Core allows an authorized attacker to elevate privileges locally.
date: "2026-11-11T01:54:42Z"
lastmod: "2027-01-02T07:16:36Z"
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
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Needs environment inventory of affected package versions.
cpes:
  - cpe:2.3:a:microsoft:asp_net_core:*:*:*:*:*:*:*:*
tags:
  - privilege-escalation
  - vulnerability
  - cve-2026-114157
  - race-condition
vendors:
  - Microsoft
products:
  - .NET 10.0 installed on Windows
  - .NET 11.0 installed on Windows
  - .NET 8.0 installed on Windows
  - .NET 9.0 installed on Windows
  - ASP.NET Core
  - Microsoft Visual Studio 2022 version 17.14
  - Microsoft Visual Studio 2026 version 18.11
  - Microsoft Visual Studio 2026 version 18.12
product_versions:
  - product: .NET 10.0 installed on Windows
    range: '>= 10.0.0, < 10.0.15'
  - product: .NET 11.0 installed on Windows
    range: '>= 11.0.0-preview.1, < 11.0.0'
  - product: .NET 8.0 installed on Windows
    range: '>= 8.0.0, < 8.0.34'
  - product: .NET 9.0 installed on Windows
    range: '>= 9.0.0, < 9.0.23'
  - product: ASP.NET Core
    range: '>= 8.0.0-preview.1.23112.2, <= 8.0.33'
  - product: Microsoft Visual Studio 2022 version 17.14
    range: '>= 17.14.0, < 17.14.45'
  - product: Microsoft Visual Studio 2026 version 18.11
    range: '>= 18.11.0, < 18.11.4'
  - product: Microsoft Visual Studio 2026 version 18.12
    range: '>= 18.0.0, < 18.12.0'
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Concurrent execution using shared resource with improper synchronization (race condition) in ASP.NET Core allows an authorized attacker to elevate privileges locally.
    confidence_band: high
cves:
  - id: CVE-2026-114157
    cvss: 7.5
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-95x6-7hq8-2c37
  - https://nvd.nist.gov/vuln/detail/CVE-2026-114157
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-114157
  - https://cveawg.mitre.org/api/cve/CVE-2026-114157
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Detection Engineering
    - Endpoint Security Team
    - Patch Management Team
  immediate_actions:
    - action: Inventory assets running Microsoft.AspNetCore.App.Runtime.win-arm64 within vulnerable versions.
      owner: IT Operations
      due: 48h
      evidence: Affected package and version range listed in GHSA.
    - action: Upgrade .NET 8.0 installed on Windows to version 8.0.34 or later to address CVE-2026-114157.
      evidence: Fixed release 8.0.34
    - action: Upgrade .NET 9.0 installed on Windows to version 9.0.23 or later to address CVE-2026-114157.
      evidence: Fixed release 9.0.23
    - action: Upgrade .NET 10.0 installed on Windows to version 10.0.15 or later to address CVE-2026-114157.
      evidence: Fixed release 10.0.15
    - action: Upgrade .NET 11.0 installed on Windows to version 11.0.0 or later to address CVE-2026-114157.
      evidence: Fixed release 11.0.0
    - action: Upgrade Microsoft Visual Studio 2022 version 17.14 to version 17.14.45 or later to address CVE-2026-114157.
      evidence: Fixed release 17.14.45
    - action: Upgrade Microsoft Visual Studio 2026 version 18.11 to version 18.11.4 or later to address CVE-2026-114157.
      evidence: Fixed release 18.11.4
    - action: Upgrade Microsoft Visual Studio 2026 version 18.12 to version 18.12.0 or later to address CVE-2026-114157.
      evidence: Fixed release 18.12.0
  hunt_leads:
    - lead: Hunt for local privilege escalation activity associated with race condition exploitation in ASP.NET Core applications through concurrent execution on shared resources.
      technique_id: T1068
      data_needed:
        - Application event logs
        - Process execution logs
        - ASP.NET Core application logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Concurrent execution using shared resource with improper synchronization ('race condition') in ASP.NET Core allows an authorized attacker to elevate privileges locally.
  mitigation_plan:
    - priority: immediate
      action: Apply security updates provided by Microsoft for the primary advisory GHSA-7phj-vgxq-r67h.
      owner: IT Operations
      addresses: CVE-2026-114157
      evidence: Advisory indicates the current entry is a duplicate of GHSA-7phj-vgxq-r67h.
    - priority: immediate
      action: Apply Microsoft security updates for CVE-2026-114157 across all vulnerable .NET and Visual Studio installations.
      addresses: CVE-2026-114157
      evidence: MSRC advisory and NVD vulnerability record
updates:
  - at: "2027-01-02T07:16:36Z"
    level: L1
    summary: added coverage for .NET 8.0 installed on Windows (>= 8.0.0, < 8.0.34) +6 products
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-114157
---

## Overview

A concurrent execution using a shared resource with improper synchronization ('race condition') vulnerability exists in ASP.NET Core, affecting multiple versions of .NET and Microsoft Visual Studio. According to the NVD and Microsoft Security Response Center (MSRC) disclosures, the vulnerability is tracked under CVE-2026-114157 and carries a CVSS v3.1 base score of 7.5 (High) as assessed by Microsoft.

## Impact

Successful exploitation allows an authorized local attacker to elevate privileges on the affected Windows system.

## Recommendation

Apply the appropriate security updates corresponding to each affected product release branch:

- Upgrade .NET 8.0 installed on Windows to version 8.0.34 or later.
- Upgrade .NET 9.0 installed on Windows to version 9.0.23 or later.
- Upgrade .NET 10.0 installed on Windows to version 10.0.15 or later.
- Upgrade .NET 11.0 installed on Windows to version 11.0.0 or later.
- Upgrade Microsoft Visual Studio 2022 version 17.14 to version 17.14.45 or later.
- Upgrade Microsoft Visual Studio 2026 version 18.11 to version 18.11.4 or later.
- Upgrade Microsoft Visual Studio 2026 version 18.12 to version 18.12.0 or later.
