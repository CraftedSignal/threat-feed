---
brief_id: brief-2026-12-17-nemesiis
event_id: brief-2026-12-17-nemesiis
revision: 6
activity_at: "2026-12-17T20:00:59Z"
revision_history:
  - revision: 2
    at: "2026-12-17T20:00:59Z"
    checksum: sha256:990a681129aefd407c37ff1d2ef7d71f2f9fa00fcc153df65ec2badadfaa9320
    summary: KEV CVE-2026-105519
    changed_fields:
      - cves
      - lastmod
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:37881f2391f979f56964b46c444b143d9d68ae500a0490abdafb964e4e976659
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2026-12-23T14:46:43Z"
    checksum: sha256:e436dc3e2bf1dc5625c68e79effee8f53ae404fdc5df1eac42ed48f9f16b5179
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 5
    at: "2026-12-28T22:27:59Z"
    checksum: sha256:0eaa94da658d02c29adff416d2661a6496668dd1ed778c3bad6dbd42626f5528
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 6
    at: "2026-12-29T13:49:47Z"
    checksum: sha256:50771129399c17b9106db65bafc455a47b4e3519073c9e3a6e305dd189372000
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Critical Remote Code Execution Vulnerabilities in Microsoft .NET Framework and IIS (CVE-2026-142748, CVE-2026-105519)
slug: 2026-12-nemesiis
description: Microsoft .NET Framework and IIS are affected by two critical remote code execution vulnerabilities which are actively exploited in the wild.
date: "2026-12-17T17:02:29Z"
lastmod: "2026-12-17T20:00:01Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-17T17:02:29Z"
  confidence: high
source_assessment: {}
cpes:
  - cpe:2.3:a:microsoft:.net_framework:3.5:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:.net_framework:3.5:-:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:.net_framework:4.6.2:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:.net_framework:4.7.1:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:.net_framework:4.7.2:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:.net_framework:4.7:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:.net_framework:4.8.1:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:.net_framework:4.8:*:*:*:*:*:*:*
  - cpe:2.3:a:siemens:desigo_cc:10.0:*:*:*:*:*:*:*
  - cpe:2.3:a:siemens:desigo_cc:8.0:*:*:*:*:*:*:*
  - cpe:2.3:a:siemens:desigo_cc:9.0:*:*:*:*:*:*:*
  - cpe:2.3:a:siemens:sentron_powermanager:10.0:*:*:*:*:*:*:*
  - cpe:2.3:a:siemens:sentron_powermanager:8.0:*:*:*:*:*:*:*
  - cpe:2.3:a:siemens:sentron_powermanager:9.0:*:*:*:*:*:*:*
  - cpe:2.3:a:siemens:sipass:-:*:*:*:*:*:*:*
  - cpe:2.3:a:siemens:siport:-:*:*:*:*:*:*:*
  - cpe:2.3:a:siemens:siveillance_video:-:*:*:*:*:*:*:*
has_poc: true
tags:
  - remote-code-execution
  - iis
  - asp.net
  - cve-2026-142748
  - cve-2026-105519
products:
  - Microsoft .NET Framework 3.5
  - Microsoft .NET Framework 4.8
  - Microsoft .NET Framework 4.8.1
product_versions:
  - product: Microsoft .NET Framework 3.5
    range: '>= 3.5.0, < 2.0.50727.9192'
  - product: Microsoft .NET Framework 4.8
    range: '>= 4.8.0, < 4.8.4813.0'
  - product: Microsoft .NET Framework 4.8.1
    range: '>= 4.8.0.0, < 4.8.9366.0'
affected_os:
  - Windows 10 version 1607
  - Windows 10 version 1809
  - Windows 10 version 21H2
  - Windows 10 version 22H2
  - Windows 11 version 24H2
  - Windows 11 version 25H2
  - Windows 11 version 26H1
  - Windows 11 version 26H2
  - Windows Server 2016
  - Windows Server 2019
  - Windows Server 2022
  - Windows Server 2025
cves:
  - id: CVE-2026-105519
    epss: 0.98558
    kev: true
    kev_status: "true"
  - id: CVE-2026-142748
    cvss: 9.8
    epss: 0.9984
    kev: true
    kev_status: "true"
references:
  - https://www.recordedfuture.com/blog/nemesiis-vulnerability-fix
  - https://cveawg.mitre.org/api/cve/CVE-2026-142748
updates:
  - at: "2026-12-17T20:00:01Z"
    level: L3
    summary: KEV CVE-2026-105519
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview
Microsoft released security updates for two critical vulnerabilities, NemesIIS (CVE-2026-142748) and CVE-2026-105519. Both flaws are included in the CISA Known Exploited Vulnerabilities catalog. Patching for these vulnerabilities requires distinct updates and system reboots.

## Vulnerability Details
### CVE-2026-142748 (NemesIIS)
This vulnerability affects classic ASP.NET applications running on .NET Framework. It involves code injection during dynamic compilation. Attackers are reportedly stealing ASP.NET machine keys, and installing the patch does not replace existing keys.

### CVE-2026-105519
This vulnerability concerns how IIS resolves path equivalence, where the request authorization and handler logic evaluate different paths, potentially leading to unauthorized access, information exposure, or remote code execution.

## Impact
Exploitation of these vulnerabilities has been observed globally against numerous organizations, including U.S. government entities. Post-compromise activity includes the deployment of web shells, cryptominers, ransomware, and the 'NemesIIS Autohunt' worm.

## Recommendation
- **Patching:** Both vulnerabilities require separate updates. The IIS fix (CVE-2026-105519) does not replace the .NET Framework update (CVE-2026-142748).
- **System Management:** A full system reboot is required for both patches to take effect. For CVE-2026-142748, rotate ASP.NET machine keys after patching.
- **Mitigation:** If immediate patching is not possible, remove unused ASP.NET components from IIS or apply Azure WAF custom rules.
