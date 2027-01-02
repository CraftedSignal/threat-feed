---
brief_id: brief-2026-12-29-halopsa-vulnerabilities
event_id: brief-2026-12-29-halopsa-vulnerabilities
revision: 5
activity_at: "2026-12-31T19:00:10Z"
revision_history:
  - revision: 2
    at: "2026-12-31T19:00:10Z"
    checksum: sha256:dea2f6d308bacd95adc55d7c909d2fd21e414f8df3318739254a85ec01832537
    summary: KEV CVE-2026-160777
    changed_fields:
      - affected_products
      - affected_vendors
      - cpes
      - cve_verification
      - cves
      - exploitation_evidence
      - lastmod
      - references
      - updates
    source_urls:
      - https://www.cve.org/CVERecord?id=CVE-2026-160777
  - revision: 3
    at: "2027-01-01T13:02:42Z"
    checksum: sha256:1b72a08e21dbbfd850e0d27864e10f9169a692660e3bcecebf75dae6f57b5264
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2027-01-01T15:19:52Z"
    checksum: sha256:e2f4069fad92b1910c69e4899b537373bf69a3ab9b2acc512f683453e71e47e2
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 5
    at: "2027-01-02T18:44:04Z"
    checksum: sha256:c5e47a90835690b1ca4e8f0f73412ca190ff16bc78e26cbe28a358b73f2afede
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'HaloPSA: Authentication bypass and unauthorized actions (CVE-2026-160777, CVE-2026-160778)'
slug: 2026-12-halopsa-vulnerabilities
description: HaloPSA contains critical vulnerabilities that allow unauthenticated attackers to execute arbitrary SQL, reset passwords, delete tickets, or perform privileged actions, with CVE-2026-160777 reported as being actively exploited.
date: "2026-12-29T16:14:06Z"
lastmod: "2026-12-31T18:51:36Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-29T16:14:06Z"
  confidence: high
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: likely
cpes:
  - cpe:2.3:a:halopsa:halopsa:*:*:*:*:*:*:*:*
  - cpe:2.3:a:usehalo:halopsa:*:*:*:*:*:*:*:*
vendors:
  - Halo Service Solutions
products:
  - HaloPSA
product_versions:
  - product: HaloPSA
    range: < 2.250.115
  - product: HaloPSA
    range: '>= 2.251.0, < 2.264.9'
cve_verification:
  CVE-2026-160777:
    status: verified
    source: nvd
    checked_at: 2026-12-31T18:37:16.962433607Z
  CVE-2026-160778:
    status: verified
    source: nvd
    checked_at: 2026-12-31T18:37:17.196727033Z
cves:
  - id: CVE-2026-160777
    cvss: 9.8
    epss: 0.08548
    kev: true
    kev_status: "true"
  - id: CVE-2026-160778
    cvss: 8.1
    epss: 0.01049
    kev_status: "false"
references:
  - https://www.ncsc.nl/alerts/kwetsbaarheden-in-halopsa-software-voor-it-dienstverleners-update-nu
  - https://cveawg.mitre.org/api/cve/CVE-2026-160777
  - https://cveawg.mitre.org/api/cve/CVE-2026-160778
  - https://www.cve.org/CVERecord?id=CVE-2026-160777
updates:
  - at: "2026-12-31T18:51:36Z"
    level: L3
    summary: KEV CVE-2026-160777
    sources:
      - cisa-kev
    source_urls:
      - https://www.cve.org/CVERecord?id=CVE-2026-160777
---

## Overview
Two critical vulnerabilities have been identified in HaloPSA. CVE-2026-160777 (CVSS 9.3/9.8) is an authentication bypass in the /api/Tickets endpoint. By setting Slack import flags _isimport and _importtype to 'slack', an unauthenticated attacker can submit nested actions, including SQL queries, to elevate privileges, reset administrator passwords, and delete tickets. CVE-2026-160778 (CVSS 8.1/9.2) is a missing authorization vulnerability in the /api/kbarticle/vote endpoint that allows an unauthenticated attacker to process privileged actions if the instance has the required feedback configuration and receives negative knowledge base article feedback.

## Impact
Unauthenticated attackers can exploit these vulnerabilities to gain administrative control over HaloPSA instances, leading to unauthorized data manipulation, credential reset, and deletion of ticketing data.

## Recommendation
Upgrade HaloPSA instances to the following versions:
- For stable releases: upgrade to 2.250.115 or later
- For beta releases: upgrade to 2.264.9 or later
