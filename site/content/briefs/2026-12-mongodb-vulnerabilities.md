---
brief_id: brief-2026-12-03-mongodb-vulnerabilities
event_id: brief-2026-12-03-mongodb-vulnerabilities
revision: 2
activity_at: "2026-12-09T21:48:32Z"
revision_history:
  - revision: 2
    at: "2026-12-09T21:48:32Z"
    checksum: sha256:1379502d4fc18abda3f975d1a252044de0429c8905eff43ddd9d188ad7a5c81c
    summary: added coverage for Python Driver (>= 1.9.0, < 4.18.2)
    changed_fields:
      - action_plan
      - affected_products
      - content
      - cpes
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - summary
      - title
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-96749
title: 'MongoDB Python Driver: BSON document encoding integer overflow (CVE-2026-96749)'
slug: 2026-12-mongodb-vulnerabilities
description: An integer overflow in the MongoDB Python Driver's native extension allows an attacker to cause an out-of-bounds write within the application process by supplying specially crafted, large BSON documents.
date: "2026-12-03T13:56:04Z"
lastmod: "2026-12-09T21:47:13Z"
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
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Awaiting vendor patch documentation.
cpes:
  - cpe:2.3:a:mongodb:python_driver:*:*:*:*:*:mongodb:*:*
vendors:
  - MongoDB
products:
  - MongoDB Drivers
  - MongoDB Integrations
  - MongoDB Libraries
  - Python Driver
product_versions:
  - product: Python Driver
    range: '>= 1.9.0, < 4.18.2'
cves:
  - id: CVE-2026-96749
    cvss: 8.4
    epss: 0.00188
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4819
  - https://nvd.nist.gov/vuln/detail/CVE-2026-96749
  - https://cveawg.mitre.org/api/cve/CVE-2026-96749
action_plan:
  priority: enrich_before_decision
  owners:
    - IT Operations
    - CTI
  enrichment_needed:
    - item: CVE Identifiers and specific affected versions
      owner: CTI
      reason: Source does not provide granular scope for the vulnerabilities.
      evidence: Source only refers to 'various MongoDB drivers, libraries, and integration components'.
  mitigation_plan:
    - priority: short_term
      action: Inventory environment for MongoDB components and prepare for updates once vendor releases patches.
      owner: IT Operations
      addresses: General MongoDB components
      evidence: BSI security advisory regarding multiple vulnerabilities.
    - priority: immediate
      action: Upgrade the MongoDB Python Driver (pymongo) to version 4.18.2 or later.
      evidence: Fixed release 4.18.2 (affected >= 1.9.0, < 4.18.2)
updates:
  - at: "2026-12-09T21:47:13Z"
    level: L2
    summary: added coverage for Python Driver (>= 1.9.0, < 4.18.2)
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-96749
---

## Overview
An integer overflow vulnerability exists in the BSON document encoding component of the MongoDB Python Driver's bundled native extension (CVE-2026-96749). The vulnerability occurs when an application encodes a document containing an unusually large amount of user-supplied data. Because size arithmetic is performed using signed 32-bit types, and the overflow protection is undefined by the C language standard, an attacker who influences this data can trigger a buffer overflow. This may result in an out-of-bounds write inside the application's memory space.

## Impact
Successful exploitation could lead to memory corruption, potentially allowing an attacker with no privileges to influence the process's execution or stability. The impact depends on the specific way the native extension was compiled and how the application handles input data.

## Recommendation
Upgrade the MongoDB Python Driver to version 4.18.2 or later to mitigate CVE-2026-96749. Organizations should identify applications using affected versions of the driver (1.9.0 through 4.18.1) and prioritize deployment of the patched release.
