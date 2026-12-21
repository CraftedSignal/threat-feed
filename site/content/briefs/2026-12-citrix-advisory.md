---
brief_id: brief-2026-12-11-citrix-advisory
event_id: brief-2026-12-11-citrix-advisory
revision: 2
activity_at: "2026-12-11T00:45:16Z"
revision_history:
  - revision: 2
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:b078b2915eb12c60ef3f4571afd65bbfd6a4e13279911438dda48d142c0dea7e
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Citrix: Multiple Product Vulnerabilities (CVE-2026-141122, CVE-2026-141123, CVE-2026-146640, CVE-2026-146641)'
slug: 2026-12-citrix-advisory
description: Citrix has released security bulletins addressing multiple vulnerabilities across NetScaler products, SecurAccess Client, and EPA Clients.
date: "2026-12-11T00:45:16Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
tags:
  - cve
  - patch-management
  - network-infrastructure
vendors:
  - Citrix
products:
  - EPA Clients for Linux
  - NetScaler ADC
  - NetScaler ADC FIPS (< 14.1-73.64 FIPS, < 13.1-37.296 FIPS & NDcPP)
  - NetScaler Console
  - NetScaler Gateway
  - NetScaler SVM
  - SecurAccess Client for Linux
  - SecurAccess Client for Windows
product_versions:
  - product: EPA Clients for Linux
    range: < 26.12.2
  - product: NetScaler ADC
    range: < 13.1-64.43, < 14.1-73.64
  - product: NetScaler Console
    range: < 14.1-74.36
  - product: NetScaler Gateway
    range: < 13.1-64.43, < 14.1-73.64
  - product: NetScaler SVM
    range: < 13.1-64.43, < 14.1-73.64
  - product: SecurAccess Client for Linux
    range: < 26.12.1
  - product: SecurAccess Client for Windows
    range: < 26.12.1.5
cves:
  - id: CVE-2026-141122
    kev_status: "false"
  - id: CVE-2026-141123
    epss: 0.01662
    kev_status: "false"
  - id: CVE-2026-146640
    kev_status: "false"
  - id: CVE-2026-146641
    kev_status: "false"
references:
  - https://cyber.gc.ca/en/alerts-advisories/citrix-security-advisory-av26-1257
  - https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697402
  - https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697390
  - https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697419
  - https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX697414
action_plan:
  priority: elevated
  owners:
    - IT Operations
  immediate_actions:
    - action: Inventory all NetScaler and Citrix client software in the environment to determine exposure to the stated vulnerable versions.
      owner: IT Operations
      due: 48h
      evidence: Source advisory AV26-1257 provides explicit version ranges for affected products.
    - action: 'Apply patches for SecurAccess Client (Windows: 26.12.1.5; Linux: 26.12.1) and EPA Clients (Linux: 26.12.2).'
      owner: IT Operations
      due: 72h
      evidence: Vendor bulletins CTX697414 and CTX697419 specify these versions as required remediations.
  mitigation_plan:
    - priority: immediate
      action: Update all vulnerable NetScaler products to the versions identified in the respective Citrix security bulletins.
      owner: IT Operations
      addresses: CVE-2026-141122, CVE-2026-141123, CVE-2026-146640, CVE-2026-146641
      evidence: Bulletin links provided in advisory AV26-1257.
---

## Overview
Citrix released security updates to address vulnerabilities affecting several products, including NetScaler Console, NetScaler ADC, NetScaler Gateway, NetScaler SVM, NetScaler ADC FIPS, SecurAccess Client, and EPA Clients. Affected users and administrators are encouraged to review the specific vendor bulletins and apply the patches corresponding to their software versions.

## Recommendation
- Identify all affected NetScaler and client software deployments using the provided version lists.
- Review the following vendor security bulletins for detailed remediation and patch installation instructions:
 - CTX697402 for NetScaler Console (CVE-2026-141122, CVE-2026-141123).
 - CTX697390 for NetScaler ADC, Gateway, and SVM.
 - CTX697419 for SecurAccess and EPA Clients for Linux (CVE-2026-146641).
 - CTX697414 for SecurAccess Client for Windows (CVE-2026-146640).
- Patch all instances of SecurAccess Client for Windows prior to 26.12.1.5.
- Patch all instances of NetScaler Console prior to 14.1-74.36.
- Patch all instances of SecurAccess Client for Linux prior to 26.12.1.
- Patch all instances of EPA Clients for Linux prior to 26.12.2.
- Apply the version-specific updates for NetScaler ADC, Gateway, SVM, and FIPS products as detailed in their respective bulletins.
