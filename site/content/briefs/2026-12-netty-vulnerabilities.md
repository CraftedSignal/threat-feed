---
brief_id: brief-2026-12-09-netty-vulnerabilities
event_id: brief-2026-12-09-netty-vulnerabilities
revision: 2
activity_at: "2026-12-10T17:58:17Z"
revision_history:
  - revision: 2
    at: "2026-12-10T17:58:17Z"
    checksum: sha256:c169c355513ecd9dd3fdc6b72ee09ff98258d7b320349ec1dd5add4680a5907a
    summary: added coverage for netty-codec-stomp (<= 4.1.141.Final) +2 products
    changed_fields:
      - action_plan
      - affected_products
      - affected_vendors
      - content
      - cves
      - lastmod
      - priority_score
      - priority_signals
      - references
      - summary
      - title
      - ttps
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-147411
title: 'Netty: STOMP codec denial of service (CVE-2026-147411)'
slug: 2026-12-netty-vulnerabilities
description: The Netty STOMP codec (netty-codec-stomp) is vulnerable to a denial of service attack where crafted STOMP frames cause excessive CPU consumption during header parsing.
date: "2026-12-09T15:50:48Z"
lastmod: "2026-12-10T17:56:52Z"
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
  validation_status: No atomic mapping possible due to lack of technical vulnerability details.
vendors:
  - Netty
  - Red Hat
products:
  - Netty
  - netty-codec-stomp
  - Red Hat build of Apache Camel for Spring Boot 4
product_versions:
  - product: netty-codec-stomp
    range: 4.2.0.Final through 4.2.21.Final
  - product: netty-codec-stomp
    range: <= 4.1.141.Final
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Netty's STOMP codec (netty-codec-stomp) is vulnerable to denial of service through excessive CPU consumption during repeated STOMP header parsing.
    confidence_band: high
cves:
  - id: CVE-2026-147411
    cvss: 7.5
    epss: 0.00596
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5126
  - https://nvd.nist.gov/vuln/detail/CVE-2026-147411
  - https://cveawg.mitre.org/api/cve/CVE-2026-147411
action_plan:
  priority: elevated
  owners:
    - Security Operations Team
    - Application Security Team
  immediate_actions:
    - action: Inventory all applications and services utilizing the Netty framework.
      owner: Application Security Team
      evidence: Source identifies multiple vulnerabilities in Netty, requiring identification of exposure points.
    - action: Upgrade netty-codec-stomp to 4.1.142.Final or 4.2.22.Final.
      evidence: Affected are users of netty-codec-stomp versions up to and including 4.1.141.Final and from 4.2.0.Final through 4.2.21.Final. The issue is fixed in 4.1.142.Final and 4.2.22.Final.
  hunt_leads:
    - lead: Identify Netty framework usage across the environment to assess potential footprint.
      data_needed:
        - Asset inventory
        - Software bill of materials (SBOM) data
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Source identifies multiple vulnerabilities in Netty, requiring identification of exposure points.
    - lead: Monitor for anomalous CPU spikes associated with STOMP message parsing threads in applications using netty-codec-stomp.
      technique_id: T1499
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: A remote peer can send crafted STOMP frames such that the time spent parsing headers on the decoding thread grows superlinearly with the input.
  mitigation_plan:
    - priority: medium_term
      action: Monitor project release notes for patched versions of Netty and update affected applications.
      owner: Application Security Team
      evidence: Standard remediation for library-level vulnerabilities as identified in the BSI report.
updates:
  - at: "2026-12-10T17:56:52Z"
    level: L2
    summary: added coverage for netty-codec-stomp (<= 4.1.141.Final) +2 products
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-147411
---

## Overview

Netty's STOMP codec (netty-codec-stomp) is vulnerable to a denial of service through excessive CPU consumption during repeated STOMP header parsing (CWE-400). A remote peer can send crafted STOMP frames such that the time spent parsing headers on the decoding thread grows superlinearly with the input, potentially starving event loops and degrading or stalling other connections served by the same thread. No authentication or special privileges are required to reach the vulnerable code path.

## Impact

Successful exploitation allows an unauthenticated remote attacker to degrade or stall application availability by consuming excessive CPU resources on the decoding thread. This impact is rated as High severity (CVSS 7.5).

## Recommendation

1. Upgrade the netty-codec-stomp dependency to 4.1.142.Final or 4.2.22.Final to resolve this vulnerability.
2. For environments using Red Hat build of Apache Camel for Spring Boot 4, monitor vendor security advisories for specific version updates, as current mitigation options are limited.
