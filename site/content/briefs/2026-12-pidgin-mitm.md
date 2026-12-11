---
brief_id: brief-2026-12-03-pidgin-mitm
event_id: brief-2026-12-03-pidgin-mitm
revision: 1
activity_at: "2026-12-03T13:57:42Z"
title: 'Pidgin: Man-in-the-middle vulnerability'
slug: 2026-12-pidgin-mitm
description: Pidgin contains a vulnerability that allows an attacker to perform a man-in-the-middle (MitM) attack.
date: "2026-12-03T13:57:42Z"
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
  verdict: pass_with_fixes
  validation_status: Awaiting vendor patch release.
vendors:
  - Pidgin
products:
  - Pidgin
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1557
    technique_name: Adversary-in-the-Middle
    evidence: Ein Angreifer kann eine Schwachstelle in Pidgin ausnutzen, um einen Man-in-the-middle Angriff durchzuführen.
    confidence_band: high
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2022-0121
action_plan:
  priority: enrich_before_decision
  owners:
    - SOC
    - IT Operations
  enrichment_needed:
    - item: CVE assignment and patch version
      owner: CTI
      reason: The source is an initial alert; specific remediation versions and CVE tracking are required for internal compliance.
      evidence: Source does not list a version range or CVE ID.
  hunt_leads:
    - lead: Investigate unusual SSL/TLS certificate warnings or connection disruptions originating from endpoints using Pidgin.
      technique_id: T1557
      data_needed:
        - Network flow logs
        - Host-based connection telemetry
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The vulnerability enables MitM attacks, which often manifest as TLS/SSL handshake failures or certificate inspection alerts on a client.
---

## Overview

A vulnerability in the Pidgin instant messaging client enables an attacker to conduct a man-in-the-middle (MitM) attack. An attacker located in the network path between the client and the server may intercept or modify communications.

## Recommendation

- Monitor official Pidgin security channels for patch releases and version updates.
- Ensure users operate the client on secure, trusted networks whenever possible until a fix is available.
