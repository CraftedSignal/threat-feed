---
brief_id: brief-2026-12-11-citrix-secure-access-client-privilege-escalation
event_id: brief-2026-12-11-citrix-secure-access-client-privilege-escalation
revision: 1
activity_at: "2026-12-11T13:03:05Z"
title: 'Citrix Secure Access Client: Local privilege escalation'
slug: 2026-12-citrix-secure-access-client-privilege-escalation
description: Multiple vulnerabilities in the Citrix Secure Access Client allow a local attacker to escalate their privileges to administrator level.
date: "2026-12-11T13:03:05Z"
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
vendors:
  - Citrix
products:
  - Citrix Secure Access Client
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Ein lokaler Angreifer kann mehrere Schwachstellen in Citrix Systems Secure Access Client ausnutzen, um seine Privilegien bis auf Administratorrechte zu erhöhen.
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5219
action_plan:
  hunt_leads:
    - lead: Identify instances where Citrix Secure Access Client service or helper processes spawn child processes that result in a change of user context to 'NT AUTHORITY\SYSTEM' or local administrator equivalent.
      technique_id: T1068
      data_needed:
        - Process Creation Events
        - Process Token Elevation Information
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Ein lokaler Angreifer kann mehrere Schwachstellen in Citrix Systems Secure Access Client ausnutzen, um seine Privilegien bis auf Administratorrechte zu erhöhen.
---

## Overview
Multiple vulnerabilities exist in the Citrix Secure Access Client that allow a local attacker to escalate their privileges to administrator level.

## Impact
Successful exploitation of these vulnerabilities allows an attacker to escalate privileges to the level of administrator on the affected system.

## Recommendation
Monitor official security communications from the vendor for updates regarding these vulnerabilities, as the source does not currently specify affected versions or remediation steps.
