---
brief_id: brief-2026-12-17-microsoft-december-rollup
event_id: brief-2026-12-17-microsoft-december-rollup
revision: 4
activity_at: "2026-12-19T11:35:16Z"
revision_history:
  - revision: 2
    at: "2026-12-19T11:35:16Z"
    checksum: sha256:48d177f3ec875926eab6c4c600683fb3be355bc8cdb7480e2c927edf72c5d267
    summary: added coverage for Windows 10 Version 1809 (10.0.17763.0 < 10.0.17763.9623) +11 products
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cpes
      - lastmod
      - qa_status
      - references
      - summary
      - title
      - ttps
      - updates
    source_urls:
      - https://www.securityweek.com/microsoft-flags-in-the-wild-exploitation-of-iis2bleed-vulnerability/
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:7b35bb50264bb0cd2f878cf143aae44157dbd736394bedfdab1a13f3a4bba177
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2027-01-01T21:31:56Z"
    checksum: sha256:006e041d50b18efc4201a2e2d783a6aab9dbc30f62c673bfe34572400631a5e5
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Microsoft IIS: HTTP.sys out-of-bounds read exploitation (CVE-2026-145705)'
slug: 2026-12-microsoft-december-rollup
description: Microsoft and CISA report active, in-the-wild exploitation of the IIS2Bleed vulnerability (CVE-2026-145705) in the Windows HTTP.sys driver, which allows remote, unauthenticated attackers to perform out-of-bounds memory reads.
date: "2026-12-17T14:42:56Z"
lastmod: "2026-12-19T11:22:29Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-17T14:42:56Z"
  confidence: high
source_assessment: {}
qa_status:
  verdict: pass
  validation_status: All facts verified against provided CNA data and article text.
cpes:
  - cpe:2.3:o:microsoft:windows_10:1809:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_10:21h2:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_10:22h2:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_11:24h2:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_11:25h2:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_11:26h1:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_11:26h2:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2025:*:*:*:*:*:*:*:*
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
  - Windows 10 Version 1809 (10.0.17763.0 < 10.0.17763.9623)
  - Windows 10 Version 21H2
  - Windows 10 Version 21H2 (10.0.19044.0 < 10.0.19044.7940)
  - Windows 10 Version 22H2
  - Windows 10 Version 22H2 (10.0.19045.0 < 10.0.19045.7940)
  - Windows 11 Version 24H2
  - Windows 11 Version 24H2 (10.0.26100.0 < 10.0.26100.10248)
  - Windows 11 Version 25H2
  - Windows 11 Version 25H2 (10.0.26200.0 < 10.0.26200.10248)
  - Windows 11 version 26H1
  - Windows 11 version 26H1 (10.0.28000.0 < 10.0.28000.3779)
  - Windows 11 Version 26H2
  - Windows 11 Version 26H2 (10.0.26300.0 < 10.0.26300.10248)
  - Windows Server 2019
  - Windows Server 2019 (10.0.17763.0 < 10.0.17763.9623)
  - Windows Server 2019 (Server Core installation)
  - Windows Server 2019 (Server Core installation) (10.0.17763.0 < 10.0.17763.9623)
  - Windows Server 2022
  - Windows Server 2022 (10.0.20348.0 < 10.0.20348.6016)
  - Windows Server 2025
  - Windows Server 2025 (10.0.26100.0 < 10.0.26100.34029)
  - Windows Server 2025 (Server Core installation)
  - Windows Server 2025 (Server Core installation) (10.0.26100.0 < 10.0.26100.34029)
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
  - Windows Server 2019
  - Windows Server 2022
  - Windows Server 2025
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: The HTTP.sys driver flaw allows remote, unauthenticated attackers to view memory from a privileged process.
    confidence_band: high
cves:
  - id: CVE-2026-142748
    epss: 0.9984
    kev: true
    kev_status: "true"
  - id: CVE-2026-145705
    epss: 0.80786
    kev: true
    kev_status: "true"
references:
  - https://cyber.gc.ca/en/alerts-advisories/microsoft-security-advisory-december-2026-monthly-rollup-av26-1243
  - https://msrc.microsoft.com/update-guide/releaseNote/2026-Dec
  - https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-142748
  - https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-145705
  - https://www.securityweek.com/microsoft-flags-in-the-wild-exploitation-of-iis2bleed-vulnerability/
  - https://cveawg.mitre.org/api/cve/CVE-2026-145705
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Patch all affected Windows and Windows Server versions to the December 2026 security updates.
      owner: IT Operations
      due: 24h
      evidence: CISA KEV catalog requirement via BOD 26-04
    - action: Rotate potentially exposed secrets such as machineKeys if exposure is suspected.
      owner: SOC
      due: 48h
      evidence: SecurityWeek article recommendation
  hunt_leads:
    - lead: Hunt for anomalous HTTP/2 or HTTP/3 traffic directed at IIS servers and investigate potential kernel-level memory access attempts.
      data_needed:
        - IIS logs
        - HTTP.sys error logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Source notes exploitation via HTTP/2 and HTTP/3 range processing
  mitigation_plan:
    - priority: immediate
      action: Upgrade to the identified fixed release version for each product.
      owner: IT Operations
      addresses: CVE-2026-145705
      evidence: CNA version bound data
updates:
  - at: "2026-12-19T11:22:29Z"
    level: L1
    summary: added coverage for Windows 10 Version 1809 (10.0.17763.0 < 10.0.17763.9623) +11 products
    sources:
      - securityweek
    source_urls:
      - https://www.securityweek.com/microsoft-flags-in-the-wild-exploitation-of-iis2bleed-vulnerability/
---

## Overview
CVE-2026-145705, also known as IIS2Bleed, is an out-of-bounds read vulnerability in the Windows HTTP.sys kernel driver, which handles HTTP requests for Microsoft IIS. The vulnerability allows a remote, unauthenticated attacker to view heap memory from a privileged process. Microsoft confirms reliable evidence of exploitation in the wild as of December 16, 2026. CISA has added the vulnerability to its Known Exploited Vulnerabilities (KEV) catalog.

## Impact
Successful exploitation can leak sensitive information such as machineKeys, connection strings, cached files, and other users' page content. Researchers noted that leaked machineKeys can be used to compromise ASP.NET ViewState, potentially enabling remote code execution (RCE). The vulnerability may also lead to kernel crashes and denial-of-service (DoS) conditions. It impacts applications using HTTP.sys to serve HTTP/2 or HTTP/3 traffic with range processing.

## Recommendation
- Patch all affected Windows and Windows Server systems with the December 2026 security updates immediately.
- If patching is not feasible, consider temporarily disabling HTTP/2 and HTTP/3 in HTTP.sys, noting this may disrupt dependent services.
- Rotate sensitive secrets, including machineKeys and connection strings, if the application environment was potentially exposed.
- Restrict access to IIS servers to trusted networks only.
