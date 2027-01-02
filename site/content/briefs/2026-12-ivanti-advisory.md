---
brief_id: brief-2026-12-09-ivanti-advisory
event_id: brief-2026-12-09-ivanti-advisory
revision: 5
activity_at: "2026-12-15T14:39:22Z"
revision_history:
  - revision: 2
    at: "2026-12-15T14:39:22Z"
    checksum: sha256:42e05eab5321addc07a02f74884f1864b41065977fc0c17b42f92bfa2ad9a3b7
    summary: poc_available
    changed_fields:
      - cve_verification
      - cves
      - has_poc
      - lastmod
      - poc_references
      - priority_signals
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=7D17BF49-27C3-501A-83AC-87FE64D1F289&utm_source=rss&utm_medium=rss
  - revision: 3
    at: "2026-12-26T03:18:41Z"
    checksum: sha256:baacb22879885f3482f92ac1a4357e95e4c2883de3db8f493a187869a9943b79
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:4554c437410859ee232e472c5d41e5cb10bb5ae116dd5e9ebb12a24d4a317794
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 5
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:1a771332445b71d6eea6e0d822f55732c1f8dbe477b943dd67ef9ccf706529bc
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Ivanti Security Advisory AV26-1242
slug: 2026-12-ivanti-advisory
description: Ivanti has reported multiple vulnerabilities affecting its IT Service Management and Virtual Traffic Manager products.
date: "2026-12-09T03:02:30Z"
lastmod: "2026-12-15T14:37:37Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:ivanti:virtual_traffic_manager:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=7D17BF49-27C3-501A-83AC-87FE64D1F289&utm_source=rss&utm_medium=rss
tags:
  - patch-management
vendors:
  - Ivanti
products:
  - IT Service Management
  - IT Service Management (On-Prem)
  - Virtual Traffic Manager
product_versions:
  - product: Virtual Traffic Manager
    range: < 22.9R7
cve_verification:
  CVE-2026-141275:
    status: verified
    source: nvd
    checked_at: 2026-12-15T14:37:37.003298863Z
  CVE-2026-142393:
    status: verified
    source: nvd
    checked_at: 2026-12-15T14:37:37.644613163Z
cves:
  - id: CVE-2026-141275
    cvss: 9.8
    epss: 0.21934
    kev_status: "false"
  - id: CVE-2026-142393
    cvss: 7.2
    epss: 0.1222
    kev_status: "false"
references:
  - https://cyber.gc.ca/en/alerts-advisories/ivanti-security-advisory-av26-1242
  - https://hub.ivanti.com/s/article/Security-Advisory-Ivanti-ITSM-Multiple-CVEs?language=en_US
  - https://hub.ivanti.com/s/article/Security-Advisory-Ivanti-Virtual-Traffic-Manager-CVE-2026-141275-CVE-2026-142393?language=en_US
  - https://sploitus.com/exploit?id=7D17BF49-27C3-501A-83AC-87FE64D1F289&utm_source=rss&utm_medium=rss
updates:
  - at: "2026-12-15T14:37:37Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=7D17BF49-27C3-501A-83AC-87FE64D1F289&utm_source=rss&utm_medium=rss
---

## Overview
Ivanti issued security advisory AV26-1242 on December 8, 2026, regarding vulnerabilities affecting IT Service Management (ITSM) and Virtual Traffic Manager products.

## Impact
- **CVE-2026-141275 (Virtual Traffic Manager):** A missing authentication vulnerability allows a remote unauthenticated attacker to bypass administrator authentication, resulting in full administrative access. CVSS 3.1 base score 9.8 (Critical).
- **CVE-2026-142393 (Virtual Traffic Manager):** An OS command injection vulnerability allows a remote authenticated attacker with admin privileges to achieve remote code execution. CVSS 3.1 base score 7.2 (High).

## Recommendation
Administrators should review the provided vendor documentation. The vendor identifies products as affected when they are prior to specified versions: IT Service Management prior to 2026.3.1.3; IT Service Management (On-Prem) prior to the November 2026 security patch for versions 2025.3, 2025.4, 2026.1, and 2026.2; and Virtual Traffic Manager prior to 22.9R7. Remediations are unknown as defined by the provided primary record evidence.
