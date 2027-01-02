---
brief_id: brief-2026-12-08-chrome-edge-vulnerabilities
event_id: brief-2026-12-08-chrome-edge-vulnerabilities
revision: 10
activity_at: "2026-12-09T04:28:29Z"
revision_history:
  - revision: 2
    at: "2026-12-09T04:28:29Z"
    checksum: sha256:d90e2156bbeed15a478ec8210b5f66e86cd631cbaeedb26103238ae4f66f6dfb
    summary: added CVE-2026-141684; chrome version < 158.0.8127.107
    changed_fields:
      - affected_products
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-141684
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:1c7c46b15ec93f2813a240b26de53ce54e6fdc5f463209758c52b9533990726b
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2026-12-23T12:05:10Z"
    checksum: sha256:218e783b5155a559110d12305f903b9847faaea55c73507a5c7ee8e35e83064f
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 5
    at: "2026-12-24T10:10:58Z"
    checksum: sha256:603d75c9aed1cc262592b3c268e4bcffb1da0b0338c1bf196f80d48236c41467
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 6
    at: "2026-12-25T01:43:46Z"
    checksum: sha256:4aa5f2aa334582522eaec663b5999344d143e6defae57a9a3d62e553b9b44760
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 7
    at: "2026-12-27T23:42:58Z"
    checksum: sha256:7b8f6cad2a0fe181fb943cf7e7677b84d1ab41c9b901079f81209e0950816fb7
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 8
    at: "2026-12-31T12:53:03Z"
    checksum: sha256:67248e37a569b689d13786c29a276eb02c9b15fcabda9debd5305f544963669a
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 9
    at: "2027-01-01T13:02:42Z"
    checksum: sha256:2c497eeeb510069fcee17165ed71a5376140f8ceb074b7ca7db64e96eb218157
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 10
    at: "2027-01-02T06:47:53Z"
    checksum: sha256:5db54968dccb27b68c94842aabf72889f2392b7803c2c74d0e83f30b16f0fa7b
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Google Chrome and Microsoft Edge: Multiple vulnerabilities'
slug: 2026-12-chrome-edge-vulnerabilities
description: Multiple unspecified vulnerabilities in Google Chrome and Microsoft Edge may allow attackers to execute arbitrary code, bypass security controls, cause denial-of-service, or manipulate/disclose data.
date: "2026-12-08T15:57:42Z"
lastmod: "2026-12-09T04:26:20Z"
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
vendors:
  - Google
  - Microsoft
products:
  - Chrome
  - Edge
product_versions:
  - product: Chrome
    range: < 158.0.8127.107
cve_verification:
  CVE-2026-141684:
    status: verified
    source: cve_program
    checked_at: 2026-12-09T04:26:20.09780517Z
cves:
  - id: CVE-2026-141684
    epss: 0.00566
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-1130
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-141684
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Ensure all managed endpoints are configured to automatically update Google Chrome and Microsoft Edge to the latest available versions.
      evidence: Users are advised to update their browsers to the latest versions to mitigate these risks.
updates:
  - at: "2026-12-09T04:26:20Z"
    level: L2
    summary: added CVE-2026-141684; chrome version < 158.0.8127.107
    sources:
      - msrc
    source_urls:
      - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-141684
---

## Overview

The BSI has reported multiple vulnerabilities affecting Google Chrome and Microsoft Edge. These flaws may enable an attacker to conduct various attacks, including arbitrary code execution, security feature bypass, denial-of-service, or unauthorized data access and manipulation. Specific CVE identifiers and technical exploitation details remain undisclosed in the current advisory. Users are strongly advised to update to the latest versions of these browsers to mitigate potential risks.

## Recommendation

- Update Google Chrome and Microsoft Edge to the latest available versions released by the vendors.
- Monitor browser update deployment status across all managed endpoints to ensure coverage.
