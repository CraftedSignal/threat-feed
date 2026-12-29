---
brief_id: brief-2026-07-microsoft-security-updates
event_id: brief-2026-07-microsoft-security-updates
revision: 2
activity_at: "2026-12-29T03:21:23Z"
revision_history:
  - revision: 2
    at: "2026-12-29T03:21:23Z"
    checksum: sha256:817f33e2655b4e206572860467b463dd3aea61eec83b2269d855788a6e67d695
    summary: added CVE-2026-47296
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-47296
title: Microsoft Security Updates — July 2026
slug: 2026-07-microsoft-security-updates
description: Roundup of Microsoft security advisories published in July 2026.
date: "2026-07-03T10:31:01Z"
lastmod: "2026-12-29T03:10:46Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:a:microsoft:365_apps:-:*:*:*:enterprise:*:x64:*
  - cpe:2.3:a:microsoft:365_apps:-:*:*:*:enterprise:*:x86:*
  - cpe:2.3:a:microsoft:edge_chromium:*:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:excel:2016:*:*:*:*:*:x64:*
  - cpe:2.3:a:microsoft:excel:2016:*:*:*:*:*:x86:*
  - cpe:2.3:a:microsoft:microsoft_365:-:*:*:*:*:macos:*:*
  - cpe:2.3:a:microsoft:office_2019:-:*:*:*:*:*:x64:*
  - cpe:2.3:a:microsoft:office_2019:-:*:*:*:*:*:x86:*
  - cpe:2.3:a:microsoft:office_2021:-:*:*:*:ltsc:-:x64:*
  - cpe:2.3:a:microsoft:office_2021:-:*:*:*:ltsc:-:x86:*
  - cpe:2.3:a:microsoft:office_2021:-:*:*:*:ltsc:macos:-:*
  - cpe:2.3:a:microsoft:office_2024:-:*:*:*:ltsc:-:x64:*
  - cpe:2.3:a:microsoft:office_2024:-:*:*:*:ltsc:-:x86:*
  - cpe:2.3:a:microsoft:office_2024:-:*:*:*:ltsc:macos:-:*
  - cpe:2.3:a:microsoft:office_online_server:*:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:sql_server_2016:*:*:*:*:*:*:x64:*
  - cpe:2.3:a:microsoft:sql_server_2017:*:*:*:*:*:*:x64:*
  - cpe:2.3:a:microsoft:sql_server_2019:*:*:*:*:*:*:x64:*
  - cpe:2.3:a:microsoft:sql_server_2022:*:*:*:*:*:*:x64:*
  - cpe:2.3:a:microsoft:sql_server_2025:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_10_1809:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_1809:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_10_21h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_10_21h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_21h2:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_11_25h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_25h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_11_26h1:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_26h1:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_server_2012:-:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2012:r2:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:-:*:x64:*
  - cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:-:*:x64:*
  - cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_server_2025:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2025:*:*:*:*:*:*:x64:*
tags:
  - roundup
vendors:
  - Microsoft
cve_verification:
  CVE-2026-40422:
    status: verified
    source: nvd
    checked_at: 2026-12-29T03:10:43.26034298Z
  CVE-2026-42982:
    status: verified
    source: nvd
    checked_at: 2026-12-29T03:10:43.819627202Z
  CVE-2026-47296:
    status: verified
    source: nvd
    checked_at: 2026-12-29T03:10:44.078374328Z
  CVE-2026-47302:
    status: verified
    source: nvd
    checked_at: 2026-12-29T03:10:44.383137273Z
  CVE-2026-50405:
    status: verified
    source: nvd
    checked_at: 2026-12-29T03:10:44.787608087Z
  CVE-2026-50503:
    status: verified
    source: nvd
    checked_at: 2026-12-29T03:10:45.126597622Z
  CVE-2026-53362:
    status: verified
    source: nvd
    checked_at: 2026-12-29T03:10:45.474284506Z
  CVE-2026-55141:
    status: verified
    source: nvd
    checked_at: 2026-12-29T03:10:45.737492033Z
  CVE-2026-56650:
    status: verified
    source: nvd
    checked_at: 2026-12-29T03:10:46.105121527Z
  CVE-2026-58299:
    status: verified
    source: nvd
    checked_at: 2026-12-29T03:10:46.373003464Z
cves:
  - id: CVE-2026-58299
    cvss: 7.5
    epss: 0.00357
    kev_status: "false"
  - id: CVE-2026-50405
    cvss: 7.8
    epss: 0.00271
    kev_status: "false"
  - id: CVE-2026-50503
    cvss: 7
    epss: 0.00214
    kev_status: "false"
  - id: CVE-2026-55141
    cvss: 7.8
    epss: 0.00383
    kev_status: "false"
  - id: CVE-2026-56650
    cvss: 7.8
    epss: 0.00312
    kev_status: "false"
  - id: CVE-2026-47296
    cvss: 7.5
    epss: 0.00642
    kev_status: "false"
  - id: CVE-2026-40422
    kev_status: unknown
  - id: CVE-2026-42982
    kev_status: unknown
  - id: CVE-2026-47302
    kev_status: unknown
  - id: CVE-2026-53362
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-47296
updates:
  - at: "2026-08-05T09:12:32Z"
    level: L1
    summary: new IOCs
    sources:
      - risky-biz
    source_urls:
      - https://therecord.media/north-korea-hackers-ransomware
  - at: "2026-08-10T13:30:38Z"
    level: L2
    summary: added CVE-2026-47302 +4
    sources:
      - the-hacker-news
    source_urls:
      - https://thehackernews.com/2026/08/new-passkey-attacks-can-recover-synced.html
  - at: "2026-08-10T14:37:36Z"
    level: L2
    summary: poc_available; added CVE-2026-40422 +4; microsoft edge version < 150.0.4078.48
    sources:
      - exploit-db
    source_urls:
      - https://www.exploit-db.com/exploits/52632
  - at: "2026-08-27T21:04:47Z"
    level: L2
    summary: added CVE-2026-50405 +4
    sources:
      - cisa-kev
    source_urls:
      - https://www.cve.org/CVERecord?id=CVE-2026-53362
  - at: "2026-12-29T03:10:46Z"
    level: L2
    summary: added CVE-2026-47296
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-47296
---

## Overview

Aggregated Microsoft security advisories for July 2026. CVEs from this cycle are folded
into the list below as they are published.

## Recommendation

Review affected products and apply Microsoft's July 2026 security updates.
