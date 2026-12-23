---
brief_id: brief-2026-12-18-haproxy-dos
event_id: brief-2026-12-18-haproxy-dos
revision: 5
activity_at: "2026-12-23T12:23:30Z"
revision_history:
  - revision: 2
    at: "2026-12-18T18:56:38Z"
    checksum: sha256:17f752bd1f0979c02b4582eb114c282848c90423f8a41241d5e60e95a118e9d8
    summary: added CVE-2026-155440; haproxy version 3.4 < 3.4.10, 3.5 < 3.5.1
    changed_fields:
      - affected_products
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-155440
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:2f829a2659069296ef996ce6899d80b5120703b53908820052c154364e712f29
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2026-12-23T12:23:30Z"
    checksum: sha256:09c107975c0da0faaf9cd228d492e2cc44ec5c841af04afb0621aa4bb6ce4460
    summary: added coverage for HAProxy
    changed_fields:
      - action_plan
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - ttps
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5510
  - revision: 5
    at: "2026-12-23T13:02:01Z"
    checksum: sha256:f29c54c7900d6caadf1c56012c4e5fa7168375c4c8a5884ceca851c302ca7305
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'HAProxy: Multiple denial of service vulnerabilities'
slug: 2026-12-haproxy-dos
description: Multiple denial-of-service vulnerabilities in HAProxy allow remote, anonymous attackers to impact service availability.
date: "2026-12-18T14:43:30Z"
lastmod: "2026-12-23T12:22:59Z"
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
cpes:
  - cpe:2.3:a:haproxy:haproxy:*:*:*:*:*:*:*:*
vendors:
  - HAProxy
products:
  - HAProxy
  - HAProxy (3.4 < 3.4.10, 3.5 < 3.5.1)
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in HAProxy ausnutzen, um einen Denial of Service Angriff durchzuführen.
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1498
    technique_name: Network Denial of Service
    evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in HAProxy ausnutzen, um einen Denial of Service Zustand herbeizuführen.
    confidence_band: high
cve_verification:
  CVE-2026-155440:
    status: verified
    source: nvd
    checked_at: 2026-12-18T18:55:56.343761791Z
cves:
  - id: CVE-2026-155440
    cvss: 7.5
    epss: 0.0102
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5409
  - https://nvd.nist.gov/vuln/detail/CVE-2026-155440
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5510
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify anomalous spikes in HAProxy process crashes or sudden restarts that coincide with incoming traffic surges or malformed request patterns.
      technique_id: T1499
      data_needed:
        - HAProxy process logs
        - System authentication/service logs
        - Network traffic flow logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in HAProxy ausnutzen, um einen Denial of Service Angriff durchzuführen.
  mitigation_plan:
    - priority: short_term
      action: Inventory all internet-facing and internal HAProxy instances to prepare for rapid patching.
      evidence: The advisory indicates vulnerabilities exist in HAProxy; inventorying assets is necessary for remediation.
    - priority: medium_term
      action: Monitor vendor security advisories for patches addressing these DoS vulnerabilities.
      owner: Security Engineering
  gaps:
    - Specific version numbers and CVE identifiers are not yet available.
    - No CVE identifiers available to facilitate automated inventory checks.
    - No specific attack patterns provided to develop detection rules.
updates:
  - at: "2026-12-18T18:55:56Z"
    level: L2
    summary: added CVE-2026-155440;
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-155440
  - at: "2026-12-23T12:22:59Z"
    level: L1
    summary: added coverage for HAProxy
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5510
---

## Overview

The German Federal Office for Information Security (BSI) has reported that multiple vulnerabilities exist in HAProxy that can be exploited by a remote, anonymous attacker to trigger a denial of service (DoS) condition. Specific CVE identifiers and affected version ranges have not been publicly disclosed at this time.

## Impact

Successful exploitation of these vulnerabilities results in a denial of service, rendering the affected HAProxy instance unavailable to legitimate users.

## Recommendation

- Inventory all deployments of HAProxy within your environment.
- Monitor the official HAProxy security advisory channels for the publication of specific vulnerability details, affected versions, and security patches.
- Prioritize the application of vendor-provided updates as soon as they are released to remediate the vulnerable software.
