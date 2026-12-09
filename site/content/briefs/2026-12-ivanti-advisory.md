---
brief_id: brief-2026-12-09-ivanti-advisory
event_id: brief-2026-12-09-ivanti-advisory
revision: 1
activity_at: "2026-12-09T03:02:30Z"
title: Ivanti Security Advisory AV26-1242
slug: 2026-12-ivanti-advisory
description: Ivanti has reported multiple vulnerabilities affecting its IT Service Management and Virtual Traffic Manager products.
date: "2026-12-09T03:02:30Z"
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
cves:
  - id: CVE-2026-141275
    cvss: 9.8
    kev_status: "false"
  - id: CVE-2026-142393
    cvss: 7.2
    kev_status: "false"
references:
  - https://cyber.gc.ca/en/alerts-advisories/ivanti-security-advisory-av26-1242
  - https://hub.ivanti.com/s/article/Security-Advisory-Ivanti-ITSM-Multiple-CVEs?language=en_US
  - https://hub.ivanti.com/s/article/Security-Advisory-Ivanti-Virtual-Traffic-Manager-CVE-2026-141275-CVE-2026-142393?language=en_US
---

## Overview
Ivanti issued security advisory AV26-1242 on December 8, 2026, regarding vulnerabilities affecting IT Service Management (ITSM) and Virtual Traffic Manager products.

## Impact
- **CVE-2026-141275 (Virtual Traffic Manager):** A missing authentication vulnerability allows a remote unauthenticated attacker to bypass administrator authentication, resulting in full administrative access. CVSS 3.1 base score 9.8 (Critical).
- **CVE-2026-142393 (Virtual Traffic Manager):** An OS command injection vulnerability allows a remote authenticated attacker with admin privileges to achieve remote code execution. CVSS 3.1 base score 7.2 (High).

## Recommendation
Administrators should review the provided vendor documentation. The vendor identifies products as affected when they are prior to specified versions: IT Service Management prior to 2026.3.1.3; IT Service Management (On-Prem) prior to the November 2026 security patch for versions 2025.3, 2025.4, 2026.1, and 2026.2; and Virtual Traffic Manager prior to 22.9R7. Remediations are unknown as defined by the provided primary record evidence.
