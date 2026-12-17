---
brief_id: brief-2026-12-17-microsoft-december-rollup
event_id: brief-2026-12-17-microsoft-december-rollup
revision: 1
activity_at: "2026-12-17T14:42:56Z"
title: 'Microsoft Monthly Security Rollup: December 2026'
slug: 2026-12-microsoft-december-rollup
description: The Microsoft December 2026 security rollup addresses multiple vulnerabilities, including CVE-2026-142748 and CVE-2026-145705, which are listed in the CISA Known Exploited Vulnerabilities catalog.
date: "2026-12-17T14:42:56Z"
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
  - Windows Server 2019
  - Windows Server 2022
  - Windows Server 2025
cves:
  - id: CVE-2026-142748
    kev: true
    kev_status: "true"
  - id: CVE-2026-145705
    kev: true
    kev_status: "true"
references:
  - https://cyber.gc.ca/en/alerts-advisories/microsoft-security-advisory-december-2026-monthly-rollup-av26-1243
  - https://msrc.microsoft.com/update-guide/releaseNote/2026-Dec
  - https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-142748
  - https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-145705
---

## Overview
Microsoft released its monthly security rollup on December 8, 2026, addressing vulnerabilities across a broad range of products. The Cybersecurity and Infrastructure Security Agency (CISA) added CVE-2026-142748 and CVE-2026-145705 to the Known Exploited Vulnerabilities (KEV) catalog on December 9 and December 16, 2026, respectively.

## Impact
CVE-2026-142748 is rated as critical (CVSS 9.8). CVE-2026-145705 is rated as high (CVSS 7.5). The specific impact for these vulnerabilities is dependent on the affected component and deployment.

## Recommendation
Administrators should review the official Microsoft Security Update Guide for December 2026 to identify the necessary patches for their environment and apply updates as they become available.
