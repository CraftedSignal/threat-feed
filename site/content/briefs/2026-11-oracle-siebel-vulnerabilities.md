---
brief_id: brief-2026-11-18-oracle-siebel-vulnerabilities
event_id: brief-2026-11-18-oracle-siebel-vulnerabilities
revision: 6
activity_at: "2026-11-19T21:12:35Z"
revision_history:
  - revision: 2
    at: "2026-11-19T21:12:35Z"
    checksum: sha256:dcb5abf64f9711adc1a7f151d1d1999d22f899de6fd2b9da7129805e61bf8572
    summary: added CVE-2026-114976; siebel crm version 22.3-26.9
    changed_fields:
      - affected_products
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-114976
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:edbf140a429547c8006991e1d416688c8d9f7e325fb91cb8f2fe888d64de86a6
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2026-12-23T05:46:43Z"
    checksum: sha256:212617187945512eb7673c928e378e28f68a80945a895c09400f6c7819abb56c
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 5
    at: "2026-12-23T19:09:34Z"
    checksum: sha256:9b1334ea85c1fe5de36558d1918c3798b213c2a8f85f4bf29801024cbf69dec1
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 6
    at: "2027-01-01T13:02:42Z"
    checksum: sha256:8efbefd02816f025afda460d8ddb7e601f8c7af08e86b6f410d783be4b7039f6
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Oracle Siebel CRM: Multiple Vulnerabilities'
slug: 2026-11-oracle-siebel-vulnerabilities
description: The BSI has reported multiple vulnerabilities in Oracle Siebel CRM that allow remote, anonymous, or authenticated attackers to compromise system confidentiality, integrity, and availability.
date: "2026-11-18T09:18:15Z"
lastmod: "2026-11-19T21:10:28Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: roughly even chance
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:oracle:siebel_crm:*:*:*:*:*:*:*:*
vendors:
  - Oracle
products:
  - Siebel CRM
product_versions:
  - product: Siebel CRM
    range: 22.3-26.9
cve_verification:
  CVE-2026-114976:
    status: verified
    source: cve_program
    checked_at: 2026-11-19T21:10:28.480169728Z
cves:
  - id: CVE-2026-114976
    epss: 0.00272
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4629
  - https://nvd.nist.gov/vuln/detail/CVE-2026-114976
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: short_term
      action: Monitor official Oracle security advisories for patches addressing the reported vulnerabilities in Siebel CRM.
      addresses: Multiple vulnerabilities in Oracle Siebel CRM
      evidence: Source identifies multiple vulnerabilities without specific CVEs or versioning.
updates:
  - at: "2026-11-19T21:10:28Z"
    level: L2
    summary: added CVE-2026-114976; siebel crm version 22.3-26.9
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-114976
---

## Overview
The BSI has issued an advisory regarding multiple vulnerabilities in Oracle Siebel CRM. These vulnerabilities can be exploited by remote attackers, including anonymous or authenticated users.

## Impact
Successful exploitation may impact the confidentiality, integrity, and availability of the affected Oracle Siebel CRM deployment.

## Recommendation
Administrators should monitor official security channels from Oracle for specific updates and guidance regarding these vulnerabilities as provided in the referenced advisory.
