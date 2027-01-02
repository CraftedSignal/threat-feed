---
brief_id: brief-2027-01-02-gimp-denial-of-service
event_id: brief-2027-01-02-gimp-denial-of-service
revision: 1
activity_at: "2027-01-02T08:37:18Z"
title: 'GIMP: Denial of service and remote code execution vulnerability'
slug: 2027-01-gimp-denial-of-service
description: A vulnerability in GIMP allows a remote, anonymous attacker to cause a denial of service or execute arbitrary code.
date: "2027-01-02T08:37:18Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Validated against response schema.
vendors:
  - GIMP
products:
  - GIMP
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4879
action_plan:
  priority: enrich_before_decision
  immediate_actions:
    - action: Inventory all endpoints running GIMP to prepare for patch deployment once vendor guidance is updated.
      evidence: Ein entfernter, anonymer Angreifer kann eine Schwachstelle in GIMP ausnutzen, um einen Denial of Service Angriff durchzuführen oder beliebigen Programmcode auszuführen.
  gaps:
    - Lack of specific fixed version releases or mitigation patches in the current advisory.
---

## Overview

A vulnerability exists in GIMP that can be exploited by a remote, anonymous attacker to conduct a denial of service attack or execute arbitrary code.

## Recommendation

Inventory systems running GIMP and monitor vendor advisory channels for patch announcements and fixed version releases.
