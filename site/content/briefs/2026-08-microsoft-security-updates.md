---
brief_id: brief-2026-08-microsoft-security-updates
event_id: brief-2026-08-microsoft-security-updates
revision: 5
activity_at: "2026-12-21T21:31:28Z"
revision_history:
  - revision: 2
    at: "2026-12-21T19:31:52Z"
    checksum: sha256:18e77fd55a22345ba76d3ee992d7126eb60c7207e79c2df08935326ca94d9fde
    summary: added CVE-2026-56179 +4
    changed_fields:
      - affected_vendors
      - content
      - cpes
      - lastmod
      - references
      - summary
      - title
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-70309
  - revision: 3
    at: "2026-12-21T21:31:28Z"
    checksum: sha256:868f18b833b84cc6f2378db6bfe0fc4b4707d879234ed3b969634058de7738e6
    summary: exploited:true
    changed_fields:
      - exploitation_evidence
      - lastmod
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 4
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:5f5dd728908415bce3af81a0fa6ac4de6a8bb225e83f8bb231c7a45121e8a1c1
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 5
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:9bea1d25f54262c62434513194af31485a48a471725e98d2201c8788ddf04ed1
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Microsoft August updates and a separate Linux kernel advisory — corrected roundup
slug: 2026-08-microsoft-security-updates
description: A corrected account of 28 Microsoft CVEs and one separate Linux kernel CVE, with per-product applicability and remediation.
date: "2026-08-01T01:41:40Z"
lastmod: "2026-12-21T21:30:43Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-08-11T00:00:00Z"
  confidence: high
cpes:
  - cpe:2.3:a:microsoft:365_apps:-:*:*:*:enterprise:*:x64:*
  - cpe:2.3:a:microsoft:365_apps:-:*:*:*:enterprise:*:x86:*
  - cpe:2.3:a:microsoft:azure_data_factory:-:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:azure_sql_database:-:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:excel:2016:*:*:*:*:*:x64:*
  - cpe:2.3:a:microsoft:excel:2016:*:*:*:*:*:x86:*
  - cpe:2.3:a:microsoft:exchange_server:2016:-:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_10:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_11:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_12:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_13:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_14:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_15:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_16:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_17:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_18:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_19:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_1:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_20:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_21:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_22:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_2:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_3:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_4:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_5:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_6:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:microsoft_365:-:*:*:*:*:macos:*:*
  - cpe:2.3:a:microsoft:office_2016:-:*:*:*:-:*:x64:*
  - cpe:2.3:a:microsoft:office_2016:-:*:*:*:-:*:x86:*
  - cpe:2.3:a:microsoft:office_2019:-:*:*:*:*:*:x64:*
  - cpe:2.3:a:microsoft:office_2019:-:*:*:*:*:*:x86:*
  - cpe:2.3:a:microsoft:office_2021:-:*:*:*:ltsc:-:x64:*
  - cpe:2.3:a:microsoft:office_2021:-:*:*:*:ltsc:-:x86:*
  - cpe:2.3:a:microsoft:office_2021:-:*:*:*:ltsc:macos:-:*
  - cpe:2.3:a:microsoft:office_2024:-:*:*:*:ltsc:-:x64:*
  - cpe:2.3:a:microsoft:office_2024:-:*:*:*:ltsc:-:x86:*
  - cpe:2.3:a:microsoft:office_2024:-:*:*:*:ltsc:macos:-:*
  - cpe:2.3:a:microsoft:sharepoint_server:*:*:*:*:subscription:*:*:*
  - cpe:2.3:a:microsoft:sharepoint_server:2016:*:*:*:enterprise:*:*:*
  - cpe:2.3:a:microsoft:sharepoint_server:2019:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:teams:-:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:windows_admin_center:-:*:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:windows_app:*:*:*:*:*:windows:*:*
  - cpe:2.3:a:microsoft:word:2016:*:*:*:*:*:x64:*
  - cpe:2.3:a:microsoft:word:2016:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_1607:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_10_1809:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_1809:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_10_21h2:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_10_21h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_10_21h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_21h2:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:x86:*
  - cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_11_25h2:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_11_25h2:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_25h2:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_11_26h1:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_11_26h1:*:*:*:*:*:*:arm64:*
  - cpe:2.3:o:microsoft:windows_11_26h1:*:*:*:*:*:*:x64:*
  - cpe:2.3:o:microsoft:windows_server_2012:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2012:-:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2012:r2:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2016:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2022:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2025:*:*:*:*:*:*:*:*
  - cpe:2.3:o:microsoft:windows_server_2025:*:*:*:*:*:*:x64:*
tags:
  - roundup
vendors:
  - Linux
  - Microsoft
cves:
  - id: CVE-2026-62873
    cvss: 9.8
    epss: 0.00528
    kev_status: unknown
  - id: CVE-2026-65667
    cvss: 10
    epss: 0.0062
    kev_status: unknown
  - id: CVE-2026-68419
    cvss: 7.8
    epss: 0.00129
    kev_status: unknown
  - id: CVE-2026-50472
    cvss: 7
    epss: 0.00246
    kev_status: unknown
  - id: CVE-2026-59133
    cvss: 8.8
    epss: 0.00941
    kev_status: unknown
  - id: CVE-2026-62715
    cvss: 6.5
    epss: 0.0048
    kev_status: unknown
  - id: CVE-2026-62737
    cvss: 7.8
    epss: 0.03514
    kev_status: "false"
  - id: CVE-2026-62785
    cvss: 8.8
    epss: 0.00837
    kev_status: unknown
  - id: CVE-2026-62815
    cvss: 9.8
    epss: 0.01238
    kev_status: "false"
  - id: CVE-2026-63513
    cvss: 7.8
    epss: 0.00352
    kev_status: unknown
  - id: CVE-2026-63515
    cvss: 7.8
    epss: 0.00352
    kev_status: unknown
  - id: CVE-2026-63517
    cvss: 5.5
    epss: 0.0036
    kev_status: unknown
  - id: CVE-2026-63518
    cvss: 7.8
    epss: 0.00352
    kev_status: unknown
  - id: CVE-2026-68820
    cvss: 7
    epss: 0.08567
    kev: true
    kev_status: "true"
  - id: CVE-2026-65783
    cvss: 7
    epss: 0.00199
    kev_status: unknown
  - id: CVE-2026-72971
    cvss: 5.5
    epss: 0.00475
    kev_status: "false"
  - id: CVE-2026-61355
    cvss: 7.8
    epss: 0.00311
    kev_status: unknown
  - id: CVE-2026-62749
    cvss: 7
    epss: 0.00199
    kev_status: unknown
  - id: CVE-2026-62781
    cvss: 8.1
    epss: 0.00519
    kev_status: unknown
  - id: CVE-2026-62832
    cvss: 7.8
    epss: 0.03375
    kev_status: "false"
  - id: CVE-2026-63528
    cvss: 5.5
    epss: 0.00345
    kev_status: unknown
  - id: CVE-2026-64901
    cvss: 8.8
    epss: 0.01908
    kev_status: unknown
  - id: CVE-2026-65679
    cvss: 8.1
    epss: 0.00566
    kev_status: unknown
  - id: CVE-2026-65779
    cvss: 7
    epss: 0.00214
    kev_status: unknown
  - id: CVE-2026-65781
    cvss: 7
    epss: 0.00199
    kev_status: unknown
  - id: CVE-2026-68805
    cvss: 7.8
    epss: 0.00325
    kev_status: unknown
  - id: CVE-2026-56179
    cvss: 8.3
    epss: 0.00234
    kev_status: unknown
  - id: CVE-2026-62834
    cvss: 9.3
    epss: 0.00294
    kev_status: unknown
  - id: CVE-2026-66309
    cvss: 9.1
    epss: 0.00472
    kev_status: unknown
  - id: CVE-2026-66798
    kev_status: unknown
  - id: CVE-2026-70341
    kev_status: unknown
  - id: CVE-2026-72984
    kev_status: unknown
  - id: CVE-2026-70309
    kev_status: unknown
references:
  - https://www.cve.org/CVERecord?id=CVE-2026-62873
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-62873
  - https://www.cve.org/CVERecord?id=CVE-2026-65667
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-65667
  - https://www.cve.org/CVERecord?id=CVE-2026-68419
  - https://git.kernel.org/stable/c/fb46d134e1b8690bed2da9005b36d32d2efd34ac
  - https://git.kernel.org/stable/c/b5029e91c63406e4f4c8d58161048b41b6f0bd8c
  - https://git.kernel.org/stable/c/ca1c29f05274b737dc964e28b97803750d7cf7ec
  - https://git.kernel.org/stable/c/dbaa37e060918c45517786e37ecab0f300b48fa9
  - https://git.kernel.org/stable/c/a846aecb931b4d65d5eafa92a0623545af46d4f2
  - https://www.cve.org/CVERecord?id=CVE-2026-50472
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-50472
  - https://www.cve.org/CVERecord?id=CVE-2026-59133
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-59133
  - https://www.cve.org/CVERecord?id=CVE-2026-62715
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-62715
  - https://www.cve.org/CVERecord?id=CVE-2026-62737
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-62737
  - https://www.cve.org/CVERecord?id=CVE-2026-62785
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-62785
  - https://www.cve.org/CVERecord?id=CVE-2026-62815
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-62815
  - https://www.cve.org/CVERecord?id=CVE-2026-63513
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-63513
  - https://www.cve.org/CVERecord?id=CVE-2026-63515
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-63515
  - https://www.cve.org/CVERecord?id=CVE-2026-63517
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-63517
  - https://www.cve.org/CVERecord?id=CVE-2026-63518
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-63518
  - https://www.cve.org/CVERecord?id=CVE-2026-68820
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-68820
  - https://www.cve.org/CVERecord?id=CVE-2026-65783
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-65783
  - https://www.cve.org/CVERecord?id=CVE-2026-72971
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-72971
  - https://www.cve.org/CVERecord?id=CVE-2026-61355
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-61355
  - https://www.cve.org/CVERecord?id=CVE-2026-62749
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-62749
  - https://www.cve.org/CVERecord?id=CVE-2026-62781
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-62781
  - https://www.cve.org/CVERecord?id=CVE-2026-62832
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-62832
  - https://www.cve.org/CVERecord?id=CVE-2026-63528
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-63528
  - https://www.cve.org/CVERecord?id=CVE-2026-64901
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-64901
  - https://www.cve.org/CVERecord?id=CVE-2026-65679
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-65679
  - https://www.cve.org/CVERecord?id=CVE-2026-65779
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-65779
  - https://www.cve.org/CVERecord?id=CVE-2026-65781
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-65781
  - https://www.cve.org/CVERecord?id=CVE-2026-68805
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-68805
  - https://www.cve.org/CVERecord?id=CVE-2026-56179
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-56179
  - https://www.cve.org/CVERecord?id=CVE-2026-62834
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-62834
  - https://www.cve.org/CVERecord?id=CVE-2026-66309
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-66309
updates:
  - at: "2026-08-28T21:20:39Z"
    level: L2
    summary: added CVE-2026-64901 +1
    sources:
      - msrc
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-66798
  - at: "2026-08-28T21:20:50Z"
    level: L2
    summary: added CVE-2026-59133 +1
    sources:
      - msrc
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-70341
  - at: "2026-08-28T21:21:01Z"
    level: L2
    summary: added CVE-2026-63528 +1
    sources:
      - msrc
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-72984
  - at: "2026-08-28T21:32:28Z"
    level: L2
    summary: added CVE-2026-56179 +4
    sources:
      - msrc
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-70309
  - at: "2026-12-21T21:30:43Z"
    level: L3
    summary: exploited:true
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Scope correction

This corrected historical roundup covers the unchanged 29 listed CVE subjects: 28 Microsoft vulnerabilities and one separate Linux kernel vulnerability. It replaces the earlier unsupported 494-CVE narrative. Each entry has its own affected products and release/build ranges; it is not a claim that one vendor update fixes every subject. The historical publication identity and update history are retained.

## Recommendation

Apply the product- and release-specific fix linked by each Microsoft CNA/MSRC entry, then verify the installed security update or fixed build against that entry. Prioritize CVE-2026-68820, which CISA lists as exploited. For CVE-2026-68419 use the Linux kernel or distribution vendor fix and verify the running fixed kernel after required maintenance; Windows updates do not remediate that issue. Follow the exact vendor product/build matrix rather than one universal patch version.

## Subject account

### CVE-2026-62873 — Microsoft 365 Admin Center Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Improper verification of cryptographic signature in Microsoft 365 Admin Center allows an unauthorized attacker to elevate privileges over a network.

**Affected product names in the CNA record:** Microsoft 365 Admin Center. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-62873

### CVE-2026-65667 — Microsoft Teams Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Missing authorization in Microsoft Teams allows an unauthorized attacker to elevate privileges over a network.

**Affected product names in the CNA record:** Microsoft Teams. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-65667

### CVE-2026-68419 — RDMA/irdma: Prevent rereg_mr for non-mem regions

**Vendor:** Linux. The Linux CNA identifies an RDMA/irdma memory-registration defect. Its kernel branch and commit applicability are separate from the Microsoft entries; use the Linux CNA and distribution guidance for remediation. It is not a Microsoft vulnerability.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-68419

### CVE-2026-50472 — Windows LUA File Virtualization Filter Driver Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Heap-based buffer overflow in Windows LUAFV allows an authorized attacker to elevate privileges locally.

**Affected product names in the CNA record:** Windows 10 Version 1607, Windows 10 Version 1809, Windows 10 Version 21H2, Windows 10 Version 22H2, Windows 11 Version 23H2, Windows 11 Version 24H2, Windows 11 Version 25H2, Windows 11 version 23H2, Windows 11 version 26H1, Windows Server 2012, Windows Server 2012 (Server Core installation), Windows Server 2012 R2, Windows Server 2012 R2 (Server Core installation), Windows Server 2016, Windows Server 2016 (Server Core installation), Windows Server 2019, Windows Server 2019 (Server Core installation), Windows Server 2022, Windows Server 2025, Windows Server 2025 (Server Core installation). Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-50472

### CVE-2026-59133 — Microsoft High Performance Computing (HPC) Pack Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Execution with unnecessary privileges in Microsoft High Performance Computing (HPC) Pack allows an authorized attacker to elevate privileges over a network.

**Affected product names in the CNA record:** Microsoft HPC Pack 2019. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-59133

### CVE-2026-62715 — Windows DHCP Server Information Disclosure Vulnerability

**Vendor:** Microsoft. Integer underflow (wrap or wraparound) in Windows DHCP Server allows an unauthorized attacker to disclose information over an adjacent network.

**Affected product names in the CNA record:** Windows Server 2012 R2, Windows Server 2012 R2 (Server Core installation), Windows Server 2016, Windows Server 2016 (Server Core installation), Windows Server 2019, Windows Server 2019 (Server Core installation), Windows Server 2022, Windows Server 2025, Windows Server 2025 (Server Core installation). Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-62715

### CVE-2026-62737 — Windows Kernel Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Untrusted pointer dereference in Windows Kernel allows an authorized attacker to elevate privileges locally.

**Affected product names in the CNA record:** Windows 11 Version 24H2, Windows 11 Version 25H2, Windows 11 version 26H1, Windows Server 2025, Windows Server 2025 (Server Core installation). Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-62737

### CVE-2026-62785 — Windows LDAP - Lightweight Directory Access Protocol Remote Code Execution Vulnerability

**Vendor:** Microsoft. Heap-based buffer overflow in Windows LDAP - Lightweight Directory Access Protocol allows an unauthorized attacker to execute code over a network.

**Affected product names in the CNA record:** Windows 10 Version 1607, Windows 10 Version 1809, Windows 10 Version 21H2, Windows 10 Version 22H2, Windows 11 Version 23H2, Windows 11 Version 24H2, Windows 11 Version 25H2, Windows 11 version 23H2, Windows 11 version 26H1, Windows Server 2012, Windows Server 2012 (Server Core installation), Windows Server 2012 R2, Windows Server 2012 R2 (Server Core installation), Windows Server 2016, Windows Server 2016 (Server Core installation), Windows Server 2019, Windows Server 2019 (Server Core installation), Windows Server 2022, Windows Server 2025, Windows Server 2025 (Server Core installation). Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-62785

### CVE-2026-62815 — Microsoft QUIC Remote Code Execution Vulnerability

**Vendor:** Microsoft. Use after free in Microsoft QUIC allows an unauthorized attacker to execute code over a network.

**Affected product names in the CNA record:** Windows 11 Version 23H2, Windows 11 Version 24H2, Windows 11 Version 25H2, Windows 11 version 23H2, Windows 11 version 26H1, Windows Server 2022, Windows Server 2025, Windows Server 2025 (Server Core installation). Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-62815

### CVE-2026-63513 — Microsoft Office Graphics Component Remote Code Execution Vulnerability

**Vendor:** Microsoft. Heap-based buffer overflow in Microsoft Office allows an unauthorized attacker to execute code locally.

**Affected product names in the CNA record:** Microsoft 365 Apps for Enterprise, Microsoft Office 2016, Microsoft Office 2019, Microsoft Office 365 for Mac, Microsoft Office LTSC 2021, Microsoft Office LTSC 2024, Microsoft Office LTSC for Mac 2021, Microsoft Office LTSC for Mac 2024. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-63513

### CVE-2026-63515 — Microsoft Office Remote Code Execution Vulnerability

**Vendor:** Microsoft. Out-of-bounds read in Microsoft Office allows an unauthorized attacker to execute code locally.

**Affected product names in the CNA record:** Microsoft 365 Apps for Enterprise, Microsoft Office 2016, Microsoft Office 2019, Microsoft Office 365 for Mac, Microsoft Office LTSC 2021, Microsoft Office LTSC 2024, Microsoft Office LTSC for Mac 2021, Microsoft Office LTSC for Mac 2024. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-63515

### CVE-2026-63517 — Microsoft Office Graphics Component Information Disclosure Vulnerability

**Vendor:** Microsoft. Out-of-bounds read in Microsoft Office allows an unauthorized attacker to disclose information locally.

**Affected product names in the CNA record:** Microsoft 365 Apps for Enterprise, Microsoft Office 2016, Microsoft Office 2019, Microsoft Office 365 for Mac, Microsoft Office LTSC 2021, Microsoft Office LTSC 2024, Microsoft Office LTSC for Mac 2021, Microsoft Office LTSC for Mac 2024. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-63517

### CVE-2026-63518 — Microsoft Office Word Remote Code Execution Vulnerability

**Vendor:** Microsoft. Heap-based buffer overflow in Microsoft Office Word allows an unauthorized attacker to execute code locally.

**Affected product names in the CNA record:** Microsoft 365 Apps for Enterprise, Microsoft Office 2019, Microsoft Office 365 for Mac, Microsoft Office LTSC 2021, Microsoft Office LTSC 2024, Microsoft Office LTSC for Mac 2021, Microsoft Office LTSC for Mac 2024, Microsoft Outlook 2016. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-63518

### CVE-2026-68820 — Windows Ancillary Function Driver for WinSock Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Use after free in Windows Ancillary Function Driver for WinSock allows an authorized attacker to elevate privileges locally.

**Affected product names in the CNA record:** Windows 10 Version 1607, Windows 10 Version 1809, Windows 10 Version 21H2, Windows 10 Version 22H2, Windows 11 Version 23H2, Windows 11 Version 24H2, Windows 11 Version 25H2, Windows 11 version 23H2, Windows 11 version 26H1, Windows Server 2012, Windows Server 2012 (Server Core installation), Windows Server 2012 R2, Windows Server 2012 R2 (Server Core installation), Windows Server 2016, Windows Server 2016 (Server Core installation), Windows Server 2019, Windows Server 2019 (Server Core installation), Windows Server 2022, Windows Server 2025, Windows Server 2025 (Server Core installation). Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-68820

### CVE-2026-65783 — Windows Autopilot Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Use after free in Windows Autopilot allows an authorized attacker to elevate privileges locally.

**Affected product names in the CNA record:** Windows 11 Version 24H2, Windows 11 Version 25H2. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-65783

### CVE-2026-72971 — Windows Container Isolation FS Filter Driver (unionfs.sys) Tampering Vulnerability

**Vendor:** Microsoft. Improper link resolution before file access ('link following') in Windows Container Isolation FS Filter Driver (unionfs.sys) allows an authorized attacker to perform tampering locally.

**Affected product names in the CNA record:** Windows 11 version 26H1. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-72971

### CVE-2026-61355 — Windows Sensor Data Service Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Heap-based buffer overflow in Windows Sensor Data Service allows an authorized attacker to elevate privileges locally.

**Affected product names in the CNA record:** Windows 10 Version 21H2, Windows 10 Version 22H2, Windows 11 Version 23H2, Windows 11 Version 24H2, Windows 11 Version 25H2, Windows 11 version 23H2, Windows 11 version 26H1, Windows Server 2022, Windows Server 2025, Windows Server 2025 (Server Core installation). Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-61355

### CVE-2026-62749 — Windows Kernel Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Use after free in Windows Kernel allows an authorized attacker to elevate privileges locally.

**Affected product names in the CNA record:** Windows 11 Version 24H2, Windows 11 Version 25H2, Windows 11 version 26H1, Windows Server 2025, Windows Server 2025 (Server Core installation). Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-62749

### CVE-2026-62781 — RPC Runtime Library Remote Code Execution Vulnerability

**Vendor:** Microsoft. Heap-based buffer overflow in RPC Runtime allows an unauthorized attacker to execute code over a network.

**Affected product names in the CNA record:** Windows 10 Version 1607, Windows 10 Version 1809, Windows 10 Version 21H2, Windows 10 Version 22H2, Windows 11 Version 23H2, Windows 11 Version 24H2, Windows 11 Version 25H2, Windows 11 version 23H2, Windows 11 version 26H1, Windows Server 2012, Windows Server 2012 (Server Core installation), Windows Server 2012 R2, Windows Server 2012 R2 (Server Core installation), Windows Server 2016, Windows Server 2016 (Server Core installation), Windows Server 2019, Windows Server 2019 (Server Core installation), Windows Server 2022, Windows Server 2025, Windows Server 2025 (Server Core installation). Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-62781

### CVE-2026-62832 — Windows User Profile Service Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Improper link resolution before file access ('link following') in Windows User Profile Service allows an authorized attacker to elevate privileges locally.

**Affected product names in the CNA record:** Windows 10 Version 21H2, Windows 10 Version 22H2, Windows 11 Version 23H2, Windows 11 Version 24H2, Windows 11 Version 25H2, Windows 11 version 23H2, Windows 11 version 26H1, Windows Server 2022, Windows Server 2025, Windows Server 2025 (Server Core installation). Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-62832

### CVE-2026-63528 — Microsoft Office Word Information Disclosure Vulnerability

**Vendor:** Microsoft. Out-of-bounds read in Microsoft Office Word allows an unauthorized attacker to disclose information locally.

**Affected product names in the CNA record:** Microsoft 365 Apps for Enterprise, Microsoft Office 2019, Microsoft Office 365 for Mac, Microsoft Office LTSC 2021, Microsoft Office LTSC 2024, Microsoft Office LTSC for Mac 2021, Microsoft Office LTSC for Mac 2024, Microsoft Word 2016. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-63528

### CVE-2026-64901 — Microsoft SharePoint Server Remote Code Execution Vulnerability

**Vendor:** Microsoft. Deserialization of untrusted data in Microsoft Office SharePoint allows an authorized attacker to execute code over a network.

**Affected product names in the CNA record:** Microsoft SharePoint Enterprise Server 2016, Microsoft SharePoint Server 2019, Microsoft SharePoint Server Subscription Edition. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-64901

### CVE-2026-65679 — Windows iSCSI Target Service Remote Code Execution Vulnerability

**Vendor:** Microsoft. Heap-based buffer overflow in Windows iSCSI Target Service allows an unauthorized attacker to execute code over a network.

**Affected product names in the CNA record:** Windows 10 Version 1607, Windows 10 Version 1809, Windows Server 2012, Windows Server 2012 (Server Core installation), Windows Server 2012 R2, Windows Server 2012 R2 (Server Core installation), Windows Server 2016, Windows Server 2016 (Server Core installation), Windows Server 2019, Windows Server 2019 (Server Core installation), Windows Server 2022, Windows Server 2025, Windows Server 2025 (Server Core installation). Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-65679

### CVE-2026-65779 — Windows Autopilot Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Use after free in Windows Autopilot allows an authorized attacker to elevate privileges locally.

**Affected product names in the CNA record:** Windows 11 Version 24H2, Windows 11 Version 25H2, Windows 11 version 26H1. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-65779

### CVE-2026-65781 — Windows Autopilot Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Use after free in Windows Autopilot allows an authorized attacker to elevate privileges locally.

**Affected product names in the CNA record:** Windows 11 Version 24H2, Windows 11 Version 25H2. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-65781

### CVE-2026-68805 — Microsoft Excel Remote Code Execution Vulnerability

**Vendor:** Microsoft. Heap-based buffer overflow in Microsoft Office Excel allows an unauthorized attacker to execute code locally.

**Affected product names in the CNA record:** Microsoft 365 Apps for Enterprise, Microsoft Excel 2016, Microsoft Office 2019, Microsoft Office 365 for Mac, Microsoft Office LTSC 2021, Microsoft Office LTSC 2024, Microsoft Office LTSC for Mac 2021, Microsoft Office LTSC for Mac 2024, Office Online Server. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-68805

### CVE-2026-56179 — Windows Network Address Translation (NAT) Spoofing Vulnerability

**Vendor:** Microsoft. Origin validation error in Windows Network Address Translation (NAT) allows an unauthorized attacker to perform spoofing over an adjacent network.

**Affected product names in the CNA record:** Windows 11 Version 24H2, Windows 11 Version 25H2, Windows 11 version 26H1, Windows Server 2025, Windows Server 2025 (Server Core installation). Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-56179

### CVE-2026-62834 — Azure Data Factory Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Improper verification of cryptographic signature in Azure Data Factory allows an unauthorized attacker to elevate privileges over a network.

**Affected product names in the CNA record:** Azure Data Factory. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-62834

### CVE-2026-66309 — Azure SQL Database Elevation of Privilege Vulnerability

**Vendor:** Microsoft. Improper access control in Azure SQL Database allows an authorized attacker to elevate privileges over a network.

**Affected product names in the CNA record:** Azure SQL Database. Refer to the linked record for the exact release/build ranges; this list does not assert that every version is affected.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-66309
