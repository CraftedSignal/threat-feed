---
brief_id: brief-2026-10-21-musl-libc-regcomp-overflow
event_id: brief-2026-10-21-musl-libc-regcomp-overflow
revision: 3
activity_at: "2026-12-31T17:32:01Z"
revision_history:
  - revision: 2
    at: "2026-12-31T17:32:01Z"
    checksum: sha256:8093747743dcccfd9885c13aa27180c88716c6d57c03a8d5b5f0682cb6d313a8
    summary: added coverage for musl (>= 0.5.0, < 1.2.7)
    changed_fields:
      - action_plan
      - affected_products
      - affected_vendors
      - content
      - cpes
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - qa_status
      - references
      - severity
      - summary
      - title
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-107891
  - revision: 3
    at: "2027-01-01T13:02:42Z"
    checksum: sha256:58547bd6469ef8f1dad0c52e9d7bbf58a716a2e40365121662e265ae28a5cd96
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'musl libc: Integer overflows in regcomp (CVE-2026-107891)'
slug: 2026-10-musl-libc-regcomp-overflow
description: musl libc versions before 1.2.7 are affected by multiple integer overflows in the regcomp function when processing untrusted regular expressions, potentially leading to heap-based memory corruption.
date: "2026-10-21T23:37:01Z"
lastmod: "2026-12-31T17:29:50Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: D
  credibility: "3"
  rating: D3
  likelihood: roughly even chance
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:musl_libc:musl:*:*:*:*:*:*:*:*
vendors:
  - musl-libc
products:
  - musl
  - musl libc
product_versions:
  - product: musl
    range: '>= 0.5.0, < 1.2.7'
cves:
  - id: CVE-2026-107891
    epss: 0.00549
    kev_status: "false"
references:
  - https://seclists.org/oss-sec/2026/q4/289
  - https://nvd.nist.gov/vuln/detail/CVE-2026-107891
  - https://cveawg.mitre.org/api/cve/CVE-2026-107891
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Upgrade musl libc to version 1.2.7 or later
      evidence: 'CVE-2026-107891 / musl: fixed release 1.2.7 (affected >= 0.5.0, < 1.2.7)'
updates:
  - at: "2026-12-31T17:29:50Z"
    level: L2
    summary: added coverage for musl (>= 0.5.0, < 1.2.7)
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-107891
---

## Overview
musl libc versions prior to 1.2.7 are affected by multiple integer overflows within the `regcomp` function. These vulnerabilities occur when the library processes untrusted regular expressions. The overflows can result in incorrect memory allocation sizes, which may subsequently lead to out-of-bounds heap write operations.

## Impact
Successful exploitation may lead to heap-based memory corruption. According to the CNA assessment, this vulnerability (CVE-2026-107891) carries a CVSS 3.1 base score of 8.1 (High), with a vector of AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H.

## Recommendation
Upgrade musl libc to version 1.2.7 or later to remediate the identified integer overflow vulnerabilities. Organizations should inventory applications linked against musl libc to identify instances requiring updates.
