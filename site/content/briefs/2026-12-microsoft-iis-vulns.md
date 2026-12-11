---
brief_id: brief-2026-12-09-microsoft-iis-vulns
event_id: brief-2026-12-09-microsoft-iis-vulns
revision: 2
activity_at: "2026-12-09T18:17:55Z"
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
title: 'Microsoft IIS and .NET Framework: RCE and Information Disclosure (CVE-2026-142748, CVE-2026-145705)'
slug: 2026-12-microsoft-iis-vulns
description: Microsoft has addressed a remote code execution vulnerability (NemesIIS) in .NET Framework and an information disclosure flaw (iis2bleed) in HTTP.sys affecting IIS servers, with active in-the-wild exploitation reported for the RCE.
date: "2026-12-09T12:34:00Z"
lastmod: "2026-12-09T18:16:56Z"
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
has_poc: true
tags:
  - vulnerability
  - rce
  - iis
  - microsoft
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
cves:
  - id: CVE-2026-142748
    cvss: 9.8
    kev: true
    kev_status: "true"
  - id: CVE-2026-145705
    kev_status: "false"
references:
  - https://cert.europa.eu/publications/security-advisories/2026-024/
  - https://cveawg.mitre.org/api/cve/CVE-2026-142748
  - https://cveawg.mitre.org/api/cve/CVE-2026-145705
updates:
  - at: "2026-12-09T18:16:56Z"
    level: L3
    summary: KEV CVE-2026-142748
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
