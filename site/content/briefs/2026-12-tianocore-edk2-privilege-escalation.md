---
brief_id: brief-2026-12-15-tianocore-edk2-privilege-escalation
event_id: brief-2026-12-15-tianocore-edk2-privilege-escalation
revision: 1
activity_at: "2026-12-15T16:05:08Z"
title: 'TianoCore EDK2: Local privilege escalation'
slug: 2026-12-tianocore-edk2-privilege-escalation
description: A vulnerability in TianoCore EDK2 allows a local attacker to escalate privileges.
date: "2026-12-15T16:05:08Z"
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
vendors:
  - TianoCore
products:
  - EDK2
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Ein lokaler Angreifer kann eine Schwachstelle in TianoCore EDK2 ausnutzen, um seine Privilegien zu erhöhen.
    confidence_band: high
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2025-1741
action_plan:
  hunt_leads:
    - lead: Identify anomalous firmware update activities or unauthorized attempts to write to SPI flash memory regions where TianoCore EDK2 components reside.
      technique_id: T1068
      data_needed:
        - Endpoint firmware update logs
        - SPI flash memory write access logs
        - UEFI configuration change events
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Ein lokaler Angreifer kann eine Schwachstelle in TianoCore EDK2 ausnutzen, um seine Privilegien zu erhöhen.
---

## Overview
A vulnerability exists in TianoCore EDK2 that can be exploited by a local attacker to increase their privileges.

## Impact
An attacker with local access may leverage this vulnerability to gain elevated privileges.

## Recommendation
Administrators should monitor for updates provided by their firmware or hardware vendors.
