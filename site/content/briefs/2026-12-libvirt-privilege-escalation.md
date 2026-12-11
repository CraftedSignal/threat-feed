---
brief_id: brief-2026-12-09-libvirt-privilege-escalation
event_id: brief-2026-12-09-libvirt-privilege-escalation
revision: 1
activity_at: "2026-12-09T16:01:06Z"
title: 'Libvirt: Local privilege escalation'
slug: 2026-12-libvirt-privilege-escalation
description: A vulnerability in libvirt allows a local attacker to execute arbitrary code with administrative privileges.
date: "2026-12-09T16:01:06Z"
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
vendors:
  - Libvirt
products:
  - libvirt
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Ein lokaler Angreifer kann eine Schwachstelle in libvirt ausnutzen, um beliebigen Programmcode mit Administratorrechten auszuführen und seine Rechte zu erweitern.
    confidence_band: high
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4935
action_plan:
  hunt_leads:
    - lead: Identify unexpected process execution or child process spawning initiated by the libvirtd daemon or its associated service accounts, specifically focusing on elevated privilege transitions.
      technique_id: T1068
      data_needed:
        - Process execution logs
        - Syslog or audit logs related to libvirt services
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Ein lokaler Angreifer kann eine Schwachstelle in libvirt ausnutzen, um beliebigen Programmcode mit Administratorrechten auszuführen und seine Rechte zu erweitern.
---

## Overview
A vulnerability exists in libvirt that can be exploited by a local attacker to execute arbitrary code with administrative privileges.

## Impact
Successful exploitation allows a local attacker to elevate their privileges to the administrative level.

## Recommendation
Refer to official security advisories for updates regarding this vulnerability.
