---
brief_id: brief-2026-11-25-adobe-aem-advisory
event_id: brief-2026-11-25-adobe-aem-advisory
revision: 4
activity_at: "2027-01-02T08:19:10Z"
revision_history:
  - revision: 2
    at: "2027-01-02T07:27:17Z"
    checksum: sha256:c6b16ef7605df58adaaf60c04d85fb7cf949bee132aeb0237be77fda43a540ce
    summary: added CVE-2026-119579 +5
    changed_fields:
      - affected_products
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-119579
  - revision: 3
    at: "2027-01-02T08:19:10Z"
    checksum: sha256:970d36c0739b4ecbd72aeaa64d6cbe62a78cb643d974c88841ae67c970bc2fb6
    summary: experience manager version AEM
    changed_fields:
      - affected_products
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-123253
  - revision: 4
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:e29395dc10b1fd51b140f01e8d65e68f0e8e4f0f38a16bfe359834e55b5a52ac
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Adobe Experience Manager vulnerabilities (APSB26-104)
slug: 2026-11-adobe-aem-advisory
description: Adobe has released a security advisory addressing multiple vulnerabilities affecting Adobe Experience Manager (AEM) Cloud Service, 6.5, and 6.5 LTS, requiring immediate administrator review and patching.
date: "2026-11-25T23:21:37Z"
lastmod: "2027-01-02T08:18:10Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Manual verification against internal asset inventory required.
cpes:
  - cpe:2.3:a:adobe:experience_manager:*:*:*:*:-:*:*:*
  - cpe:2.3:a:adobe:experience_manager:*:*:*:*:aem_cloud_service:*:*:*
  - cpe:2.3:a:adobe:experience_manager:6.5:*:*:*:lts:*:*:*
  - cpe:2.3:a:adobe:experience_manager:6.5:-:*:*:lts:*:*:*
  - cpe:2.3:a:adobe:experience_manager:6.5:sp1:*:*:lts:*:*:*
  - cpe:2.3:a:adobe:experience_manager:6.5:sp2:*:*:lts:*:*:*
  - cpe:2.3:a:adobe:experience_manager:6.5:sp3:*:*:lts:*:*:*
vendors:
  - Adobe
products:
  - Adobe Experience Manager (AEM) 6.5 (<= Service Pack 26 / 25 / 24 - Cumulative Hotfix for GRANITE-76751)
  - Adobe Experience Manager (AEM) 6.5 LTS (<= Service Pack 3 / 2 / 1 - Cumulative Hotfix for GRANITE-76751)
  - Adobe Experience Manager (AEM) Cloud Service
  - Experience Manager
  - Experience Manager (AEM)
product_versions:
  - product: Adobe Experience Manager (AEM) Cloud Service
    range: <= 2026.11.29643
cve_verification:
  CVE-2026-119579:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:26:14.473777473Z
  CVE-2026-121357:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:26:14.701939019Z
  CVE-2026-123253:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:26:14.983892695Z
  CVE-2026-123256:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:26:15.212901031Z
  CVE-2026-123266:
    status: verified
    source: nvd
    checked_at: 2027-01-02T07:26:15.442065938Z
  CVE-2026-132877:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T07:26:15.721260224Z
cves:
  - id: CVE-2026-123266
    cvss: 9.9
    epss: 0.02773
    kev_status: "false"
  - id: CVE-2026-132877
    epss: 0.02635
    kev_status: "false"
  - id: CVE-2026-123253
    cvss: 8.7
    epss: 0.01071
    kev_status: "false"
  - id: CVE-2026-121357
    cvss: 8.7
    epss: 0.00523
    kev_status: "false"
  - id: CVE-2026-119579
    cvss: 8.7
    epss: 0.00919
    kev_status: "false"
  - id: CVE-2026-123256
    cvss: 7.1
    epss: 0.00673
    kev_status: "false"
references:
  - https://cyber.gc.ca/en/alerts-advisories/adobe-security-advisory-av26-1205
  - https://www.adobe.com/trust/security/products/experience-manager/apsb26-104.html
  - https://nvd.nist.gov/vuln/detail/CVE-2026-119579
  - https://nvd.nist.gov/vuln/detail/CVE-2026-121357
  - https://nvd.nist.gov/vuln/detail/CVE-2026-123253
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Security Operations
  immediate_actions:
    - action: Inventory all Adobe Experience Manager installations.
      owner: IT Operations
      due: 48h
      evidence: Advisory lists specific versions for AEM Cloud Service, 6.5, and 6.5 LTS.
    - action: Review Adobe Security Bulletin APSB26-104 for patch details.
      owner: Security Operations
      due: 24h
      evidence: Source directs administrators to the official Adobe Security Bulletin.
  mitigation_plan:
    - priority: immediate
      action: Apply cumulative hotfixes for GRANITE-76751 for on-premises AEM 6.5 and 6.5 LTS, and update AEM Cloud Service to the latest available version.
      owner: IT Operations
      addresses: AEM 6.5 and 6.5 LTS cumulative hotfix requirement
      evidence: Advisory specifies cumulative hotfixes for GRANITE-76751 as the remediation path.
updates:
  - at: "2027-01-02T07:26:15Z"
    level: L2
    summary: added CVE-2026-119579 +5
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-119579
  - at: "2027-01-02T08:18:10Z"
    level: L2
    summary: experience manager version AEM
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-123253
---

## Overview

Adobe has published security advisory APSB26-104 regarding vulnerabilities impacting Adobe Experience Manager (AEM) deployments. The affected versions include AEM Cloud Service, AEM 6.5, and AEM 6.5 LTS. Technical details regarding the vulnerability type were not explicitly disclosed in the initial advisory; administrators must consult the vendor-provided bulletin to determine the specific security implications and required hotfixes.

## Recommendation

* Inventory all instances of Adobe Experience Manager across the enterprise to identify vulnerable versions.
* Review the official Adobe Security Bulletin (APSB26-104) to confirm the specific patch requirements and update procedures for each identified product version.
* Apply the necessary updates, specifically addressing the cumulative hotfixes mentioned for the GRANITE-76751 tracking reference for on-premises versions.
