---
brief_id: brief-2026-12-siemens-security-updates
event_id: brief-2026-12-siemens-security-updates
revision: 2
activity_at: "2026-12-08T14:12:48Z"
revision_history:
  - revision: 2
    at: "2026-12-08T14:12:48Z"
    checksum: sha256:604e2368a45eade783fa876c09a57bf4cacbc7a345f0bec9cc81209409c4b978
    summary: added CVE-2025-40943
    changed_fields:
      - content
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2025-40943
title: Siemens Security Updates - December 2026
slug: 2026-12-siemens-security-updates
description: Roundup of Siemens security advisories published in December 2026.
date: "2026-12-08T14:05:23Z"
lastmod: "2026-12-08T14:12:12Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:a:siemens:simit_simulation_platform:*:*:*:*:*:*:*:*
  - cpe:2.3:o:siemens:simatic_cfu_diq_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:siemens:simatic_cfu_pa_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:siemens:simatic_s7-1500_cpu_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:siemens:simatic_s7-300_cpu_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:siemens:simatic_s7-400_pn\/dp_v7_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:siemens:simatic_s7-400h_v6_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:siemens:simatic_s7-410_v10_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:siemens:simatic_s7-410_v8_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:siemens:simatic_tdc_cp51m1_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:siemens:simatic_tdc_cpu555_firmware:*:*:*:*:*:*:*:*
  - cpe:2.3:o:siemens:simatic_winac_rtx_firmware:*:*:*:*:*:*:*:*
tags:
  - roundup
vendors:
  - Siemens
cve_verification:
  CVE-2022-25622:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:08:15.021407492Z
  CVE-2025-40943:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:12:12.580399783Z
  CVE-2026-33859:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:43.400209556Z
  CVE-2026-33860:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:43.669385081Z
  CVE-2026-101197:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:25.844957753Z
  CVE-2026-101198:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:32.141889996Z
  CVE-2026-103862:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:32.388210911Z
  CVE-2026-121879:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:29.19490247Z
  CVE-2026-136162:
    status: verified
    source: nvd
    checked_at: 2026-12-08T14:05:43.052287533Z
cves:
  - id: CVE-2026-121879
    product: SICAM FCM Configurator (All versions)
    cvss: 9.8
    kev_status: "false"
  - id: CVE-2026-101197
    product: SCALANCE LPE9403 (All versions)
    cvss: 7.1
    kev_status: "false"
  - id: CVE-2026-103862
    product: Polarion (< V2506.2610)
    cvss: 8.8
    kev_status: "false"
  - id: CVE-2026-136162
    product: SIMATIC Drive Controller
    cvss: 7.5
    kev_status: "false"
  - id: CVE-2022-25622
    product: SIMATIC CFU DIQ firmware
    cvss: 5.3
    epss: 0.00901
    kev_status: "false"
  - id: CVE-2025-40943
    cvss: 9.6
    epss: 0.00558
    kev_status: "false"
  - id: CVE-2026-33859
    kev_status: unknown
  - id: CVE-2026-33860
    kev_status: unknown
  - id: CVE-2026-101198
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2025-40943
updates:
  - at: "2026-12-08T14:05:29Z"
    level: L2
    summary: added CVE-2026-101197, CVE-2026-103862, CVE-2026-136162
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-101197
      - https://nvd.nist.gov/vuln/detail/CVE-2026-103862
      - https://nvd.nist.gov/vuln/detail/CVE-2026-136162
  - at: "2026-12-08T14:08:15Z"
    level: L2
    summary: added CVE-2022-25622
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2022-25622
  - at: "2026-12-08T14:12:12Z"
    level: L2
    summary: added CVE-2025-40943
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2025-40943
---

## Overview

This roundup covers 5 Siemens security vulnerabilities. CVSS base scores range from 5.3 to 9.8. None are reported as actively exploited at the time of release. The issues affect Polarion, SCALANCE LPE9403, SICAM FCM Configurator, SIMATIC CFU DIQ firmware, SIMATIC Drive Controller.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-121879](#cve-2026-121879) | SICAM FCM Configurator (All versions) | Critical | 9.8 |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-121879) (authoritative) |
| [CVE-2026-101197](#cve-2026-101197) | SCALANCE LPE9403 (All versions) | High | 7.1 |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-101197) (authoritative) |
| [CVE-2026-103862](#cve-2026-103862) | Polarion (< V2506.2610) | High | 8.8 |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-103862) (authoritative) |
| [CVE-2026-136162](#cve-2026-136162) | SIMATIC Drive Controller | High | 7.5 |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-136162) (authoritative) |
| [CVE-2022-25622](#cve-2022-25622) | SIMATIC CFU DIQ firmware | Medium | 5.3 | 0.90% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-25622) (authoritative) |


## Recommendation

Review affected products and apply Siemens's December 2026 security updates.

## CVE-2026-121879

SICAM FCM Configurator is vulnerable to a directory path traversal issue (CWE-23) that allows an unauthenticated remote attacker to overwrite arbitrary local files. Successful exploitation can lead to arbitrary code execution on the host running the configurator. No patch is currently available; users are advised to implement network-level protections such as firewalls and segmentation.

Affected products:
- SICAM FCM Configurator (All versions)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-121879

## CVE-2026-101197

Siemens SCALANCE LPE9403 and LPE9423 edge computing devices contain memory corruption vulnerabilities, including an out-of-bounds write (CVE-2026-101197) and an integer underflow (CVE-2026-101198). These vulnerabilities allow an unauthenticated attacker with adjacent network access to trigger a denial-of-service condition. Siemens recommends configuring DCP to read-only mode to mitigate potential exploitation of the affected DCP functionality.

Affected products:
- SCALANCE LPE9403 (All versions)
- SCALANCE LPE9423 (All versions)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-101197

## CVE-2026-103862

Siemens Polarion is affected by multiple vulnerabilities, including path traversal, SSRF, and resource exhaustion. Notably, CVE-2026-103862 allows an authenticated low-privileged user to achieve RCE by uploading arbitrary content to a web-accessible directory. Other issues include SSRF (CVE-2026-33860), which also permits code execution, and a DoS vulnerability (CVE-2026-33859) affecting ZooKeeper components. Users should update to the patched versions as specified in the Siemens security advisory.

Affected products:
- Polarion (< V2506.2610)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-103862

## CVE-2026-136162

Multiple SIMATIC S7 series PLCs and controllers are vulnerable to denial-of-service and unauthorized memory disclosure due to improper validation of input in the PUT/GET and BRCV SFB communication blocks. These vulnerabilities allow an unauthenticated remote attacker to disrupt device operations or potentially leak sensitive information. Successful exploitation requires specific knowledge of S7 connection parameters and configurations.

Affected products:
- SIMATIC Drive Controller
- SIMATIC ET 200SP Open Controller
- SIMATIC S7-1500

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-136162

## CVE-2022-25622

The PROFINET (PNIO) stack, when integrated with the Interniche IP stack, improperly handles internal resources for TCP segments with invalid TCP-Header lengths. An attacker can exploit this to trigger a denial of service (DoS) condition on affected Siemens industrial control devices by sending specially crafted TCP segments.

Affected products:
- SIMATIC CFU DIQ firmware
- SIMATIC CFU PA firmware
- SIMATIC S7-300 CPU firmware
- SIMATIC S7-400H V6 firmware
- SIMATIC S7-400 PN/DP V7 firmware
- SIMATIC S7-410 V8 firmware
- SIMATIC S7-410 V10 firmware
- SIMATIC S7-1500 CPU firmware
- SIMATIC TDC CP51M1 firmware
- SIMATIC TDC CPU555 firmware
- SIMATIC WinAC RTX firmware
- SIMIT Simulation Platform

Source: https://nvd.nist.gov/vuln/detail/CVE-2022-25622
