---
brief_id: brief-2026-11-26-oracle-fusion-vulnerabilities
event_id: brief-2026-11-26-oracle-fusion-vulnerabilities
revision: 2
activity_at: "2026-12-03T13:58:29Z"
revision_history:
  - revision: 2
    at: "2026-12-03T13:58:29Z"
    checksum: sha256:2d1dd360fe8487d60646a91d01cf5cf95bae5bd477cf88e6e1feb43be6ff8799
    summary: added coverage for Fusion Middleware
    changed_fields:
      - action_plan
      - lastmod
      - references
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2024-0899
title: 'Oracle Fusion Middleware: Multiple vulnerabilities'
slug: 2026-11-oracle-fusion-vulnerabilities
description: Oracle Fusion Middleware contains multiple unspecified vulnerabilities that can be exploited by remote anonymous or authenticated attackers to compromise the confidentiality, integrity, and availability of the system.
date: "2026-11-26T21:47:21Z"
lastmod: "2026-12-03T13:56:46Z"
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
  validation_status: Awaiting further vendor detail for technical validation.
vendors:
  - Oracle
products:
  - Fusion Middleware
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-1203
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2024-0899
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - CTI
    - SOC
  immediate_actions:
    - action: Inventory all Oracle Fusion Middleware deployments.
      owner: IT Operations
      due: 48h
      evidence: Source warning regarding system compromise risk.
  enrichment_needed:
    - item: CVE identifiers and specific affected product versions
      owner: CTI
      reason: The advisory currently lists vulnerabilities without specific CVE mappings, preventing targeted patching or detection engineering.
      evidence: Source does not provide CVEs or specific version numbers.
    - item: CVE identifiers for WID-SEC-2024-0899
      owner: CTI
      reason: Vulnerability scope is currently underspecified; requires matching to specific Oracle CPU releases.
      evidence: BSI advisory lacks granular vulnerability metadata.
  mitigation_plan:
    - priority: short_term
      action: Inventory all deployed Oracle Fusion Middleware instances and prepare for emergency patching once vendor details are released.
      owner: IT Operations
      addresses: Oracle Fusion Middleware
      evidence: BSI advisory indicates multiple vulnerabilities affecting system integrity and availability.
updates:
  - at: "2026-12-03T13:56:46Z"
    level: L1
    summary: added coverage for Fusion Middleware
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2024-0899
---

## Overview

Oracle has disclosed the existence of multiple vulnerabilities affecting its Fusion Middleware platform. These vulnerabilities can be exploited by remote attackers who are either anonymous or authenticated to the system. Successful exploitation may lead to a compromise of confidentiality, integrity, and availability of the affected system.

## Recommendation

Identify all instances of Oracle Fusion Middleware within your environment and monitor the official Oracle security advisory portal for upcoming patch releases and further technical details concerning these vulnerabilities.
