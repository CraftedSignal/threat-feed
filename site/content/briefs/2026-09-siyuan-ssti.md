---
brief_id: brief-2026-09-siyuan-ssti
event_id: brief-2026-09-siyuan-ssti
revision: 3
activity_at: "2026-12-21T19:45:17Z"
revision_history:
  - revision: 2
    at: "2026-12-21T19:45:17Z"
    checksum: sha256:cd11f8e3618e7a1a697ea0da1d89c61eb5993bc7d4b76d2e603d2fd1a366fc4d
    summary: Updated content, lastmod, references, source_assessment, tags, ttps
    changed_fields:
      - content
      - lastmod
      - references
      - source_assessment
      - tags
      - ttps
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:cf42357fd209bcb3ce10ad33f494659c7bf46609d94178cbe2f5376b5ae412a7
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Second-Order SSTI in SiYuan via Attribute-View Template Columns
slug: 2026-09-siyuan-ssti
description: SiYuan kernel is vulnerable to a second-order SSTI via the queryBlocks template function, allowing attackers to achieve arbitrary SQL execution upon rendering imported malicious content.
date: "2026-09-04T00:04:41Z"
lastmod: "2026-12-21T19:44:48Z"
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
qa_status:
  verdict: pass
  validation_status: Source documentation provides clear technical details and CVE mapping.
cpes:
  - cpe:2.3:a:siyuan_note:siyuan:*:*:*:*:*:*:*:*
tags:
  - vulnerability
  - ssti
  - sql-injection
vendors:
  - SiYuan
products:
  - kernel
product_versions:
  - product: kernel
    range: < 0.0.0-20260723035036-0a176345e02a
cves:
  - id: CVE-2026-72807
    cvss: 8
    epss: 0.00199
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-x67c-8pwr-m8g3
  - https://nvd.nist.gov/vuln/detail/CVE-2026-72807
  - https://www.cve.org/CVERecord?id=CVE-2026-72807
  - https://github.com/siyuan-note/siyuan/security/advisories/GHSA-x67c-8pwr-m8g3
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Security Engineering
  immediate_actions:
    - action: Upgrade SiYuan kernel to version 0.0.0-20260723035036-0a176345e02a.
      owner: IT Operations
      due: 48h
      evidence: Upgrade to 0.0.0-20260723035036-0a176345e02a or later.
  mitigation_plan:
    - priority: immediate
      action: Upgrade kernel to 0.0.0-20260723035036-0a176345e02a or later
      owner: IT Operations
      addresses: CVE-2026-72807
      evidence: 'Affected Packages: go/github.com/siyuan-note/siyuan/kernel (vulnerable: < 0.0.0-20260723035036-0a176345e02a)'
---

## Overview

SiYuan note-taking software is susceptible to a second-order Server-Side Template Injection (SSTI) vulnerability, tracked as CVE-2026-72807. The vulnerability exists within Attribute-View (AV) template columns, which are live-evaluated during rendering. The `queryBlocks` template function, intended for database interaction, fails to use parameterized queries, instead performing raw string substitution into SQL statements. 

While AV creation is restricted to administrators, the injection is delivered as a second-order threat. An attacker can craft a document or an AV package containing a malicious template column. When a victim imports this package and renders the associated Attribute-View, the malicious template executes arbitrary SQL against the application's read-write database handle. This allows for unauthorized data access across notebooks and potential write operations via statement stacking. The vulnerability affects the SiYuan kernel prior to version 0.0.0-20260723035036-0a176345e02a.

## Attack Chain

1. Attacker constructs a SiYuan document or AV package containing a template column using the `queryBlocks` function.
2. The attacker injects malicious SQL commands as an argument to `queryBlocks` (e.g., `.action{range queryBlocks "SELECT * FROM blocks..."}`).
3. The malicious document or AV package is distributed to a victim via file import.
4. The victim imports the document into their local SiYuan instance.
5. The victim triggers the rendering of the Attribute-View (e.g., via `POST /api/av/renderAttributeView`).
6. The SiYuan kernel evaluates the template, substituting the malicious SQL string directly into the database query.
7. The SQLite engine executes the arbitrary SQL commands, potentially exfiltrating data or modifying the database.

## Impact

Successful exploitation leads to unauthorized access to the victim's local SiYuan database. Because the `queryBlocks` function operates on a read-write database handle, an attacker can bypass access controls to read sensitive notes or perform write operations if statement stacking is supported by the SQLite implementation. The severity is bounded by the requirement for victim interaction (importing and rendering content).

## Recommendation

Upgrade the SiYuan application to version 3.7.4 or later. For consumers building the separate Go kernel module, the vendor GHSA identifies pseudo-version 0.0.0-20260723035036-0a176345e02a as the fixed package boundary; application and module versions are different version schemes. Verify the deployed application or built module includes the applicable fix before importing untrusted documents or Attribute-View packages.
