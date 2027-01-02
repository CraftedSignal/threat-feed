---
brief_id: brief-2027-01-02-teamviewer-privilege-escalation
event_id: brief-2027-01-02-teamviewer-privilege-escalation
revision: 1
activity_at: "2027-01-02T08:18:09Z"
title: 'TeamViewer Full Client: Multiple Privilege Escalation Vulnerabilities'
slug: 2027-01-teamviewer-privilege-escalation
description: Multiple vulnerabilities in the TeamViewer Full Client allow a local attacker to escalate privileges on the affected system.
date: "2027-01-02T08:18:09Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Checked against prompt rules and response schema.
tags:
  - privilege-escalation
  - local-attack
vendors:
  - TeamViewer
products:
  - Full Client
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Ein lokaler Angreifer kann mehrere Schwachstellen in TeamViewer Full Client ausnutzen, um seine Privilegien zu erweitern.
    confidence_band: high
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5517
action_plan:
  priority: elevated
  owners:
    - Endpoint Security Team
    - System Administrators
  immediate_actions:
    - action: Inventory all systems running TeamViewer Full Client to assess exposure to local privilege escalation.
      owner: System Administrators
      evidence: Advisory states multiple vulnerabilities in TeamViewer Full Client allow local privilege escalation.
  hunt_leads:
    - lead: Search for exploitation activity or local privilege escalation attempts associated with TeamViewer Full Client vulnerabilities.
      technique_id: T1068
      data_needed:
        - TeamViewer application logs
        - process execution logs
        - local system telemetry
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Ein lokaler Angreifer kann mehrere Schwachstellen in TeamViewer Full Client ausnutzen, um seine Privilegien zu erweitern.
  mitigation_plan:
    - priority: short_term
      action: Apply vendor security updates for TeamViewer Full Client as soon as released.
      owner: Endpoint Security Team
      addresses: TeamViewer Full Client
      evidence: Vulnerabilities affect TeamViewer Full Client.
  gaps:
    - Specific fixed version numbers are currently missing from the advisory.
---

## Overview

Multiple vulnerabilities in the TeamViewer Full Client can be exploited by a local attacker to elevate their privileges on the affected system.

## Impact

Local attackers can achieve privilege escalation on the affected host running TeamViewer Full Client.

## Recommendation

Inventory systems running the TeamViewer Full Client and apply vendor-supplied updates or patches as soon as they become available.
