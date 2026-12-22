---
brief_id: brief-2026-12-22-trellix-hx-vulnerabilities
event_id: brief-2026-12-22-trellix-hx-vulnerabilities
revision: 1
activity_at: "2026-12-22T16:23:06Z"
title: 'Trellix HX appliances: Multiple vulnerabilities'
slug: 2026-12-trellix-hx-vulnerabilities
description: Trellix reported multiple vulnerabilities affecting Trellix HX Primary and HX-DMZ appliances, with confirmed exploitation in the wild.
date: "2026-12-22T16:23:06Z"
type: threat
types:
  - threat
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Information sourced directly from CCSS and Trellix.
vendors:
  - Trellix
products:
  - Trellix HX Primary
  - Trellix HX-DMZ
product_versions:
  - product: Trellix HX Primary
    range: < 10.0.5
  - product: Trellix HX Primary
    range: < 5.3.3
  - product: Trellix HX-DMZ
    range: < 10.0.5
references:
  - https://cyber.gc.ca/en/alerts-advisories/trellix-security-advisory-av26-1293
  - https://www.trellix.com/trust/security-update-for-trellix-hx-appliances/
  - https://www.trellix.com/trust/
action_plan:
  priority: immediate_escalation
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all Trellix HX appliances within the environment.
      owner: IT Operations
      due: 24h
      evidence: Trellix indicates that a vulnerability impacting Trellix HX is exploited in the wild.
    - action: Update all Trellix HX Primary appliances to version 10.0.5 or 5.3.3, and Trellix HX-DMZ appliances to 10.0.5.
      owner: IT Operations
      due: 24h
      evidence: As of December 14, 2026, Trellix is affected by vulnerabilities in the following products.
  hunt_leads:
    - lead: Monitor appliance management logs and network activity for signs of unauthorized access to Trellix HX administrative interfaces.
      data_needed:
        - Administrative access logs
        - VPN logs
        - Firewall logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Trellix indicates that a vulnerability impacting Trellix HX is exploited in the wild.
---

## Overview

On December 14, 2026, Trellix disclosed vulnerabilities impacting Trellix HX Primary and Trellix HX-DMZ appliances. Trellix has confirmed that at least one of these vulnerabilities is currently being exploited in the wild. Affected versions include all releases prior to 10.0.5 for both appliances, and versions prior to 5.3.3 for the Trellix HX Primary appliance.

## Impact

The vendor confirms active in-the-wild exploitation of the vulnerabilities impacting Trellix HX appliances. The specific nature, impact, and technical details of these vulnerabilities remain undisclosed by the vendor and the Cyber Centre.

## Recommendation

Administrators and users must inventory all Trellix HX appliances and update them to version 10.0.5 or later, or 5.3.3 or later for the HX Primary branch, as required. Consult the official Trellix Trust Center for specific patch availability and deployment instructions.
