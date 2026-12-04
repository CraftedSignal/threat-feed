---
brief_id: brief-2026-12-cisco-security-updates
event_id: brief-2026-12-cisco-security-updates
revision: 4
activity_at: "2026-12-04T20:54:22Z"
revision_history:
  - revision: 2
    at: "2026-12-04T19:04:31Z"
    checksum: sha256:acbca3731ccae44d7883cb25830beb82b401dd627ecc49f85b5c15a2ab22c382
    summary: added CVE-2025-20111, CVE-2025-20191, CVE-2025-20241
    changed_fields:
      - content
      - cves
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2025-20111
      - https://nvd.nist.gov/vuln/detail/CVE-2025-20191
      - https://nvd.nist.gov/vuln/detail/CVE-2025-20241
  - revision: 3
    at: "2026-12-04T20:38:19Z"
    checksum: sha256:1e490b407813829b1e04466a1f4c366fb4e10a37c2592ac290db396b3f9c5780
    summary: added CVE-2024-20289
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2024-20289
  - revision: 4
    at: "2026-12-04T20:54:22Z"
    checksum: sha256:61db256b1ce943108a8ce95da076c31a147ae51b17c26b4c862e8db86d97f3f1
    summary: added CVE-2024-20289
    changed_fields:
      - content
      - cves
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2024-20289
title: Cisco Security Updates - December 2026
slug: 2026-12-cisco-security-updates
description: Roundup of Cisco security advisories published in December 2026.
date: "2026-12-04T18:45:51Z"
lastmod: "2026-12-04T20:36:58Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:o:cisco:nx-os:10.1\(1\):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.1\(2\):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.1\(2t\):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.2(2a):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.2\(1\):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.2\(1q\):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.2\(2\):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.2\(3\):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.2\(3t\):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.2\(3v\):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.2\(4\):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.2\(5\):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.2\(6\):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.3(3o):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.3(3p):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.3(3q):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.3(3r):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.3(3w):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.3(3x):*:*:*:*:*:*:*
  - cpe:2.3:o:cisco:nx-os:10.3(4):*:*:*:*:*:*:*
tags:
  - roundup
vendors:
  - Cisco
cve_verification:
  CVE-2024-20289:
    status: verified
    source: nvd
    checked_at: 2026-12-04T20:36:58.259303511Z
  CVE-2024-20446:
    status: verified
    source: nvd
    checked_at: 2026-12-04T18:46:18.527204249Z
  CVE-2025-20111:
    status: verified
    source: nvd
    checked_at: 2026-12-04T18:46:18.840842463Z
  CVE-2025-20191:
    status: verified
    source: nvd
    checked_at: 2026-12-04T18:46:20.234352136Z
  CVE-2025-20241:
    status: verified
    source: nvd
    checked_at: 2026-12-04T18:46:21.600461109Z
cves:
  - id: CVE-2024-20446
    product: NX-OS Software
    cvss: 8.6
    epss: 0.00784
    kev_status: "false"
  - id: CVE-2025-20111
    product: Nexus 3000 Series Switches
    cvss: 7.4
    epss: 0.00319
    kev_status: "false"
  - id: CVE-2025-20191
    product: IOS Software
    cvss: 7.4
    epss: 0.00248
    kev_status: "false"
  - id: CVE-2025-20241
    product: Nexus 3000 Series Switches
    cvss: 7.4
    epss: 0.00291
    kev_status: "false"
  - id: CVE-2024-20289
    product: NX-OS
    cvss: 4.4
    epss: 0.00418
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2024-20289
updates:
  - at: "2026-12-04T18:45:51Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2024-20446
  - at: "2026-12-04T18:46:18Z"
    level: L2
    summary: added CVE-2025-20111, CVE-2025-20191, CVE-2025-20241
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2025-20111
      - https://nvd.nist.gov/vuln/detail/CVE-2025-20191
      - https://nvd.nist.gov/vuln/detail/CVE-2025-20241
  - at: "2026-12-04T20:36:58Z"
    level: L2
    summary: added CVE-2024-20289
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2024-20289
---

## Overview

This roundup covers 5 Cisco security vulnerabilities. CVSS base scores range from 4.4 to 8.6. None are reported as actively exploited at the time of release. The issues affect IOS Software, NX-OS, NX-OS Software, Nexus 3000 Series Switches.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2024-20446](#cve-2024-20446) | NX-OS Software | High | 8.6 | 0.78% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-20446) (authoritative) |
| [CVE-2025-20111](#cve-2025-20111) | Nexus 3000 Series Switches | High | 7.4 | 0.32% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-20111) (authoritative) |
| [CVE-2025-20191](#cve-2025-20191) | IOS Software | High | 7.4 | 0.25% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-20191) (authoritative) |
| [CVE-2025-20241](#cve-2025-20241) | Nexus 3000 Series Switches | High | 7.4 | 0.29% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-20241) (authoritative) |
| [CVE-2024-20289](#cve-2024-20289) | NX-OS | Medium | 4.4 | 0.42% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-20289) (authoritative) |


## By product

- **Nexus 3000 Series Switches**: [CVE-2025-20111](#cve-2025-20111), [CVE-2025-20241](#cve-2025-20241)

## Recommendation

Review affected products and apply Cisco's December 2026 security updates.

## CVE-2024-20446

Cisco NX-OS Software contains a vulnerability in the DHCPv6 relay agent that allows an unauthenticated, remote attacker to trigger a denial of service (DoS). By sending a crafted DHCPv6 RELAY-REPLY message to an IPv6 address configured on the device, an attacker can cause the dhcp_snoop process to repeatedly crash, leading to a device reload and system-wide DoS.

Affected products:
- NX-OS Software

Source: https://nvd.nist.gov/vuln/detail/CVE-2024-20446

## CVE-2025-20111

A vulnerability in the health monitoring diagnostics of Cisco Nexus 3000 and 9000 series switches running in standalone NX-OS mode allows an unauthenticated, adjacent attacker to trigger a denial-of-service condition via an unexpected device reload. The issue stems from incorrect processing of specially crafted Ethernet frames, which, when sent at a sustained rate, lead to the device crash.

Affected products:
- Nexus 3000 Series Switches
- Nexus 9000 Series Switches

Source: https://nvd.nist.gov/vuln/detail/CVE-2025-20111

## CVE-2025-20191

A denial of service (DoS) vulnerability exists in the Switch Integrated Security Features (SISF) of multiple Cisco software platforms due to improper handling of DHCPv6 packets. An unauthenticated, adjacent attacker can trigger a device reload by sending a crafted DHCPv6 packet to an affected interface.

Affected products:
- IOS Software
- IOS XE Software
- NX-OS Software
- AireOS Software

Source: https://nvd.nist.gov/vuln/detail/CVE-2025-20191

## CVE-2025-20241

CVE-2025-20241 is a denial-of-service vulnerability in the IS-IS routing protocol feature of Cisco NX-OS Software. An unauthenticated, adjacent attacker can trigger an unexpected restart of the IS-IS process and a device reload by sending a specially crafted IS-IS packet, due to insufficient input validation during parsing.

Affected products:
- Nexus 3000 Series Switches
- Nexus 9000 Series Switches

Source: https://nvd.nist.gov/vuln/detail/CVE-2025-20241

## CVE-2024-20289

CVE-2024-20289 is a command injection vulnerability in Cisco NX-OS Software caused by insufficient input validation within the Command Line Interface (CLI). An authenticated, local, low-privileged attacker can exploit this by providing crafted arguments to a specific command, leading to arbitrary command execution on the underlying operating system with the privileges of the currently logged-in user.

Affected products:
- NX-OS

Source: https://nvd.nist.gov/vuln/detail/CVE-2024-20289
