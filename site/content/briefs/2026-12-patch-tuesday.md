---
brief_id: brief-2026-12-15-patch-tuesday
event_id: brief-2026-12-15-patch-tuesday
revision: 9
activity_at: "2026-12-15T20:55:47Z"
revision_history:
  - revision: 2
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:0013d3b6f7feabafd156a2f1ee5ffbfe147bf255cbf074db33319777c5831120
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 3
    at: "2026-12-23T14:46:43Z"
    checksum: sha256:051853c5d75542231bec98982600cd5edc6501e6da30ae2268b614a9619068ed
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:2087267942bae1e0208ca0568d64b462f3fd87f635062c553c540116e329ae55
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 5
    at: "2026-12-28T22:27:59Z"
    checksum: sha256:5685e2b7c539dfeee604e44ed88a2ee7a885bb0e9b33a137fbe164dab7906d61
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 6
    at: "2026-12-29T21:22:52Z"
    checksum: sha256:bf47b0eba4d72c65e5991a5a6284cf7dccc545c8acaef890fd4e3512137ede4b
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 7
    at: "2026-12-31T12:53:03Z"
    checksum: sha256:b69ec2f77e7c5be5799e723a0a394b745103ba1cfa14b8de1aea4b51d3b448fa
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 8
    at: "2027-01-01T13:02:42Z"
    checksum: sha256:2cd8c7acef2311eceaeaf4f697d979cd630cc8c0e3fd8e9f74ec91ff320f2c88
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 9
    at: "2027-01-02T06:47:53Z"
    checksum: sha256:5e471fc580114a648aba8e167f4a7211dec30643bcc56573c97220f7497a5f0c
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Microsoft December 2026 Security Updates: Vulnerabilities and Zero-Days'
slug: 2026-12-patch-tuesday
description: Microsoft's December 2026 security release addresses 1,314 vulnerabilities, including critical zero-days in Azure API Management, Microsoft Exchange Server, and Windows Hyper-V.
date: "2026-12-15T20:55:47Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-15T20:55:47Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Content verified against provided CVE data and CrowdStrike analysis.
cpes:
  - cpe:2.3:o:microsoft:windows_10:1809:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_10:21h2:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_10:22h2:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_11:24h2:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2025:*:*:*:*:*:*:*
has_poc: true
tags:
  - vulnerability
  - patch-tuesday
  - windows
  - cloud
vendors:
  - Microsoft
products:
  - Azure API Management
  - Microsoft Exchange Server
  - Microsoft Office
  - Outlook
  - PowerPoint
  - Visio
  - Windows 10 Version 1607
  - Windows 10 Version 1809
  - Windows 10 Version 21H2
  - Windows 10 Version 22H2
  - Windows 11 Version 24H2
  - Windows 11 Version 25H2
  - Windows 11 version 26H1
  - Windows 11 Version 26H2
  - Windows Server 2016
  - Windows Server 2019
  - Windows Server 2022
  - Windows Server 2025
product_versions:
  - product: Windows 10 Version 1607
    range: '>= 10.0.14393.0, < 10.0.14393.9782'
affected_os:
  - Windows 10
  - Windows 11
  - Windows Server 2016
  - Windows Server 2019
  - Windows Server 2022
  - Windows Server 2025
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Microsoft Exchange Server has six Critical or exploited vulnerabilities this month, including an actively exploited zero-day, reinforcing its persistent status as a high-value target for initial access operations.
    confidence_band: high
cves:
  - id: CVE-2026-116709
    epss: 0.00408
    kev_status: "false"
  - id: CVE-2026-116711
    epss: 0.00426
    kev_status: "false"
  - id: CVE-2026-116713
    epss: 0.00395
    kev_status: "false"
  - id: CVE-2026-118158
    epss: 0.0554
    kev_status: "false"
  - id: CVE-2026-122804
    epss: 0.00543
    kev_status: "false"
  - id: CVE-2026-130143
    epss: 0.00678
    kev_status: "false"
  - id: CVE-2026-130228
    epss: 0.00821
    kev_status: "false"
  - id: CVE-2026-130273
    epss: 0.00696
    kev_status: "false"
  - id: CVE-2026-139934
    epss: 0.11676
    kev: true
    kev_status: "true"
  - id: CVE-2026-141671
    epss: 0.0093
    kev_status: "false"
  - id: CVE-2026-145693
    epss: 0.37377
    kev: true
    kev_status: "true"
references:
  - https://www.crowdstrike.com/en-us/blog/patch-tuesday-analysis-december-2026/
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Rotate secrets and credentials for all Azure API Management instances.
      owner: IT Operations
      due: 24h
      evidence: CVE-2026-139934 remediation does not invalidate credentials that may have been exposed prior to the fix.
    - action: Deploy December 2026 security updates to all Windows and Exchange infrastructure.
      owner: IT Operations
      due: 48h
      evidence: Microsoft December 2026 security update release.
  hunt_leads:
    - lead: Investigate Azure API Management access logs for unauthorized administrative or policy-manipulation patterns.
      technique_id: T1190
      data_needed:
        - Azure API Management Activity Logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: CVE-2026-139934 is an actively exploited critical elevation of privilege vulnerability.
---

## Overview
Microsoft released security updates in December 2026 addressing 1,314 vulnerabilities, including 105 critical flaws, two actively exploited zero-days, and two publicly disclosed zero-days. Key risks include remote code execution (RCE) and elevation of privilege (EoP) across Windows, Office, and cloud service components.

## Impact
- **Azure API Management:** CVE-2026-139934 is an actively exploited critical elevation of privilege vulnerability (CVSS 9.8) allowing unauthenticated network attackers to elevate privileges. Compromise may expose credentials and secrets managed by the gateway.
- **Microsoft Exchange Server:** CVE-2026-145693 is an actively exploited critical cross-site scripting spoofing vulnerability (CVSS 9.3) allowing code execution in Outlook on the web sessions. CVE-2026-118158 also enables unauthenticated RCE via email attachments.
- **Windows Hyper-V:** Vulnerabilities including CVE-2026-116709 and CVE-2026-116711 enable RCE against the hypervisor, while CVE-2026-116713 targets privilege escalation. This affects both dedicated hosts and endpoints utilizing Virtualization-Based Security.
- **Office Applications:** Preview-pane functionality in applications like Visio, PowerPoint, and Outlook allows code execution via five distinct CVEs, including CVE-2026-122804, CVE-2026-130143, CVE-2026-130228, CVE-2026-130273, and CVE-2026-141671.

## Recommendation
- Prioritize patching for all listed critical and exploited vulnerabilities.
- For Azure API Management (CVE-2026-139934), rotate all stored or Key Vault-referenced secrets, as the server-side fix applied on November 19, 2026, does not invalidate previously exposed credentials.
- Investigate downstream systems accessed via compromised Azure API Management gateways for unauthorized activity.
- Review CISA logging reference architecture guidance to enhance visibility into authentication fabric and hypervisor-related telemetry.
