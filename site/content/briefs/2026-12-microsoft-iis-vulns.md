---
brief_id: brief-2026-12-09-microsoft-iis-vulns
event_id: brief-2026-12-09-microsoft-iis-vulns
revision: 6
activity_at: "2026-12-17T03:02:14Z"
revision_history:
  - revision: 2
    at: "2026-12-09T18:17:55Z"
    checksum: sha256:4ead725e0a2458be8f25979d1b4489545d1580cda578eff7c6e0b0391b7e9b3c
    summary: KEV CVE-2026-142748
    changed_fields:
      - cves
      - lastmod
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 3
    at: "2026-12-15T11:13:20Z"
    checksum: sha256:2c77ba156e8d739408b73fbff389f87979c2e5614b119971c299e5232316892f
    summary: added coverage for Microsoft .NET Framework 3.5 (>= 3.5.0, < 2.0.50727.9192) +6 products
    changed_fields:
      - action_plan
      - affected_os
      - cpes
      - cves
      - lastmod
      - priority_score
      - priority_signals
      - qa_status
      - references
      - tags
      - ttps
      - updates
    source_urls:
      - https://watchtowr.com/intelligence/active-exploitation-insights-from-nemesiis-cve-2026-142748/
  - revision: 4
    at: "2026-12-17T03:02:14Z"
    checksum: sha256:eef987be77f87efecdf91a604026a24dd1926cf335a4022b1e53595da948ccf4
    summary: KEV CVE-2026-145705
    changed_fields:
      - cves
      - lastmod
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 5
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:a12fa693a58dcd92da11e1bad2851e82a5b32cbc47116b3a65ce1539788ac22a
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 6
    at: "2027-01-01T21:31:56Z"
    checksum: sha256:2e2186a00f482d075b349dbd7c2f94a95bdb54343c263e62e2f3b7d16843406b
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Microsoft IIS and .NET Framework: RCE and Information Disclosure (CVE-2026-142748, CVE-2026-145705)'
slug: 2026-12-microsoft-iis-vulns
description: Microsoft has addressed a remote code execution vulnerability (NemesIIS) in .NET Framework and an information disclosure flaw (iis2bleed) in HTTP.sys affecting IIS servers, with active in-the-wild exploitation reported for the RCE.
date: "2026-12-09T12:34:00Z"
lastmod: "2026-12-17T03:01:18Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://cert.europa.eu/publications/security-advisories/2026-024/
  observed_at: "2026-12-09T12:34:00Z"
  confidence: high
source_assessment: {}
qa_status:
  verdict: pass
  validation_status: All facts sourced from watchTowr intelligence and CVE registry.
cpes:
  - cpe:2.3:a:microsoft:.net_framework:3.5:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:.net_framework:4.6.2:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:.net_framework:4.7.1:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:.net_framework:4.7.2:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:.net_framework:4.7:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:.net_framework:4.8:*:*:*:*:*:*:*
has_poc: true
tags:
  - vulnerability
  - rce
  - iis
  - microsoft
  - remote-code-execution
  - aspnet
  - exploitation
vendors:
  - Microsoft
products:
  - Microsoft .NET Framework 3.5
  - Microsoft .NET Framework 4.6.2
  - Microsoft .NET Framework 4.7
  - Microsoft .NET Framework 4.7.1
  - Microsoft .NET Framework 4.7.2
  - Microsoft .NET Framework 4.8
  - Microsoft .NET Framework 4.8.1
  - Windows 10 Version 1809
  - Windows 10 Version 21H2
  - Windows 10 Version 22H2
  - Windows 11 Version 24H2
  - Windows 11 Version 25H2
  - Windows 11 version 26H1
  - Windows 11 Version 26H2
  - Windows Server 2019
  - Windows Server 2019 (Server Core installation)
  - Windows Server 2022
  - Windows Server 2025
  - Windows Server 2025 (Server Core installation)
product_versions:
  - product: Microsoft .NET Framework 3.5
    range: '>= 3.5.0, < 2.0.50727.9192'
  - product: Microsoft .NET Framework 4.8
    range: '>= 4.8.0, < 4.8.4813.0'
  - product: Microsoft .NET Framework 4.8.1
    range: '>= 4.8.0.0, < 4.8.9366.0'
  - product: Windows 10 Version 1809
    range: '>= 10.0.17763.0, < 10.0.17763.9623'
  - product: Windows 10 Version 21H2
    range: '>= 10.0.19044.0, < 10.0.19044.7940'
  - product: Windows 10 Version 22H2
    range: '>= 10.0.19045.0, < 10.0.19045.7940'
  - product: Windows 11 Version 24H2
    range: '>= 10.0.26100.0, < 10.0.26100.10248'
  - product: Windows 11 Version 25H2
    range: '>= 10.0.26200.0, < 10.0.26200.10248'
  - product: Windows 11 version 26H1
    range: '>= 10.0.28000.0, < 10.0.28000.3779'
  - product: Windows 11 Version 26H2
    range: '>= 10.0.26300.0, < 10.0.26300.10248'
  - product: Windows Server 2019
    range: '>= 10.0.17763.0, < 10.0.17763.9623'
  - product: Windows Server 2019 (Server Core installation)
    range: '>= 10.0.17763.0, < 10.0.17763.9623'
  - product: Windows Server 2022
    range: '>= 10.0.20348.0, < 10.0.20348.6016'
  - product: Windows Server 2025
    range: '>= 10.0.26100.0, < 10.0.26100.34029'
  - product: Windows Server 2025 (Server Core installation)
    range: '>= 10.0.26100.0, < 10.0.26100.34029'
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
    evidence: NemesIIS (CVE-2026-142748) is a pre-authentication, logic-only remote code execution vulnerability in Microsoft IIS and ASP.NET , exploitable in a single, unauthenticated HTTP GET request.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.003
    subtechnique_name: Windows Command Shell
    evidence: A smaller number of attackers tried to execute operating system commands like whoami and exfiltrate hostnames for the same benign purposes.
    confidence_band: high
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1552
    technique_name: Unsecured Credentials
    subtechnique_id: T1552.001
    subtechnique_name: Credentials In Files
    evidence: We walk through how attacks escalated from benign probes to cryptominers and machine key theft
    confidence_band: high
cves:
  - id: CVE-2026-142748
    cvss: 9.8
    epss: 0.9984
    kev: true
    kev_status: "true"
  - id: CVE-2026-145705
    epss: 0.80786
    kev: true
    kev_status: "true"
references:
  - https://cert.europa.eu/publications/security-advisories/2026-024/
  - https://cveawg.mitre.org/api/cve/CVE-2026-142748
  - https://cveawg.mitre.org/api/cve/CVE-2026-145705
  - https://watchtowr.com/intelligence/active-exploitation-insights-from-nemesiis-cve-2026-142748/
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Inventory all Windows servers running IIS and ASP.NET to identify versions of .NET Framework.
      owner: IT Operations
      due: 24h
      evidence: If you run internet-facing IIS with ASP.NET and haven't applied the December updates, assume compromise and start triaging.
    - action: Apply the December 2026 security patches provided by Microsoft to address CVE-2026-142748.
      owner: IT Operations
      due: 48h
      evidence: Microsoft shipped the fix on Patch Tuesday, 8 December.
  hunt_leads:
    - lead: Hunt for HTTP requests in web server logs containing sequences of triple-dots (...), cookieless session markers (X(A)), and potential Unicode separators (U+2028 or U+2029).
      technique_id: T1190
      data_needed:
        - IIS Web Server Logs
        - HTTP Request URI
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An .aspx request carrying the cookieless prefix, a smart-quote, a Unicode separator and a ... traversal into a WinSxS path can be trivially identified, matched, and blocked.
    - lead: Search for HTTP responses containing 'X-Marker' headers or 'hacked' strings, indicating successful exploitation.
      technique_id: T1190
      data_needed:
        - IIS Web Server Logs
        - HTTP Response Headers
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: 'If the HTTP response returns carrying a X-Marker: hackedhacked header, the attackers code has successfully executed, and the bug is proven.'
  mitigation_plan:
    - priority: immediate
      action: Apply Microsoft December 2026 updates.
      owner: IT Operations
      addresses: CVE-2026-142748
      evidence: Microsoft shipped the fix on Patch Tuesday, 8 December.
updates:
  - at: "2026-12-09T18:16:56Z"
    level: L3
    summary: KEV CVE-2026-142748
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - at: "2026-12-12T08:44:11Z"
    level: L1
    summary: added coverage for Microsoft .NET Framework 3.5 (>= 3.5.0, < 2.0.50727.9192) +6 products
    sources:
      - watchtowr
    source_urls:
      - https://watchtowr.com/intelligence/active-exploitation-insights-from-nemesiis-cve-2026-142748/
  - at: "2026-12-17T03:01:18Z"
    level: L3
    summary: KEV CVE-2026-145705
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview
On 8 December 2026, Microsoft released security updates addressing two critical vulnerabilities affecting Microsoft Internet Information Services (IIS). CVE-2026-142748 (NemesIIS) is a remote code execution vulnerability in ASP.NET on .NET Framework. CVE-2026-145705 (iis2bleed) is an information disclosure vulnerability in HTTP.sys capable of leaking 'web.config' contents.

## Attack Chain
CVE-2026-142748 was initially not known to be exploited. Following the publication of a proof-of-concept exploit by VulnCheck, GreyNoise recorded in-the-wild exploitation of this vulnerability.

## Impact
CVE-2026-142748 allows remote code execution. CVE-2026-145705 allows the disclosure of 'web.config' file contents.

## Recommendation
CERT-EU recommends applying the .NET Framework and Windows security updates as soon as possible, prioritizing internet-facing IIS servers. For systems where exposure cannot be excluded, administrators should check for compromise and rotate machine keys and other secrets.
