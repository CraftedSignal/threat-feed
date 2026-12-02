---
brief_id: brief-2026-12-adobe-security-updates
event_id: brief-2026-12-adobe-security-updates
revision: 5
activity_at: "2026-12-02T15:19:21Z"
revision_history:
  - revision: 2
    at: "2026-12-01T19:29:15Z"
    checksum: sha256:3cbc80d8c64e8e2c5f88b4e54b7ed918da40ac247e7a316177099c51f2fe07c4
    summary: added CVE-2026-123256
    changed_fields:
      - content
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-123256
  - revision: 3
    at: "2026-12-01T19:32:23Z"
    checksum: sha256:ea1327ca1c2e33e0923b4d178a69030c349e074d68e731fb59a444b3cdf49f5b
    summary: added CVE-2026-123256
    changed_fields:
      - content
      - cves
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-123256
  - revision: 4
    at: "2026-12-02T15:16:25Z"
    checksum: sha256:cfeeb2d47a05547e74f82a3f919a65f6742ebd76d6a96cd98396c13ee2c3c1a4
    summary: added CVE-2026-113516
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-113516
  - revision: 5
    at: "2026-12-02T15:19:21Z"
    checksum: sha256:dcd820f9641e83a6e81e78518710f7606e328c1c7f787b81719e4a2c8e9b893f
    summary: added CVE-2026-113516
    changed_fields:
      - content
      - cves
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-113516
title: Adobe Security Updates - December 2026
slug: 2026-12-adobe-security-updates
description: Roundup of Adobe security advisories published in December 2026.
date: "2026-12-01T19:27:09Z"
lastmod: "2026-12-02T15:14:48Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
cpes:
  - cpe:2.3:a:adobe:after_effects:*:*:*:*:*:*:*:*
  - cpe:2.3:a:adobe:connect:*:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.10.e:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.10:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.11.g:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.11.h:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.11:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.12:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:connect:12.9:*:*:*:*:-:*:*
  - cpe:2.3:a:adobe:experience_manager:*:*:*:*:-:*:*:*
  - cpe:2.3:a:adobe:experience_manager:*:*:*:*:aem_cloud_service:*:*:*
  - cpe:2.3:a:adobe:experience_manager:6.5:*:*:*:lts:*:*:*
tags:
  - roundup
vendors:
  - Adobe
cve_verification:
  CVE-2026-113516:
    status: verified
    source: nvd
    checked_at: 2026-12-02T15:14:40.153303495Z
  CVE-2026-121900:
    status: verified
    source: nvd
    checked_at: 2026-12-02T15:14:43.485549432Z
  CVE-2026-121913:
    status: verified
    source: nvd
    checked_at: 2026-12-02T15:14:46.18804404Z
  CVE-2026-123256:
    status: verified
    source: nvd
    checked_at: 2026-12-02T15:14:48.406648958Z
cves:
  - id: CVE-2026-121900
    product: Connect
    cvss: 8.3
    epss: 0.0096
    kev_status: "false"
  - id: CVE-2026-121913
    product: Connect
    cvss: 8.8
    epss: 0.00866
    kev_status: "false"
  - id: CVE-2026-123256
    product: Experience Manager
    cvss: 7.1
    epss: 0.00577
    kev_status: "false"
  - id: CVE-2026-113516
    product: After Effects (<= 26.5)
    cvss: 7.8
    epss: 0.00272
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-113516
updates:
  - at: "2026-12-01T19:27:09Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-121900
  - at: "2026-12-01T19:27:11Z"
    level: L2
    summary: added CVE-2026-121913
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-121913
  - at: "2026-12-01T19:28:58Z"
    level: L2
    summary: added CVE-2026-123256
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-123256
  - at: "2026-12-02T15:14:48Z"
    level: L2
    summary: added CVE-2026-113516
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-113516
---

## Overview

This roundup covers 4 Adobe security vulnerabilities. CVSS base scores range from 7.1 to 8.8. None are reported as actively exploited at the time of release. The issues affect After Effects, Connect, Experience Manager.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-121900](#cve-2026-121900) | Connect | High | 8.3 | 0.96% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-121900) (authoritative) |
| [CVE-2026-121913](#cve-2026-121913) | Connect | High | 8.8 | 0.87% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-121913) (authoritative) |
| [CVE-2026-123256](#cve-2026-123256) | Experience Manager | High | 7.1 | 0.58% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-123256) (authoritative) |
| [CVE-2026-113516](#cve-2026-113516) | After Effects (<= 26.5) | High | 7.8 | 0.27% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-113516) (authoritative) |


## By product

- **Connect**: [CVE-2026-121900](#cve-2026-121900), [CVE-2026-121913](#cve-2026-121913)

## Recommendation

Review affected products and apply Adobe's December 2026 security updates.

## CVE-2026-121900

Adobe Connect is vulnerable to SQL injection, which could allow a low-privileged attacker to execute arbitrary SQL commands and potentially lead to arbitrary code execution in the context of the application user. This vulnerability does not require user interaction for exploitation.

Affected products:
- Connect

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-121900

## CVE-2026-121913

Adobe Connect is vulnerable to an incorrect authorization flaw that allows a low-privileged attacker to escalate their privileges to access sensitive information or restricted functionality without requiring user interaction.

Affected products:
- Connect

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-121913

## CVE-2026-123256

Adobe Experience Manager contains an incorrect authorization vulnerability that allows a low-privileged attacker to bypass security controls and obtain unauthorized write access to the system. The vulnerability does not require user interaction for exploitation.

Affected products:
- Experience Manager

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-123256

## CVE-2026-113516

Adobe released a security update addressing multiple vulnerabilities in After Effects, including out-of-bounds writes, buffer overflows, path traversal, and input validation issues. These vulnerabilities could lead to arbitrary code execution, denial-of-service, or memory exposure if a user is tricked into opening a malicious file. There are no reports of active exploitation in the wild.

Affected products:
- After Effects (<= 26.5)
- After Effects (<= 25.6.6)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-113516
