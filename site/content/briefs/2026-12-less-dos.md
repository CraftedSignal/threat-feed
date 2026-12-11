---
brief_id: brief-2026-12-07-less-dos
event_id: brief-2026-12-07-less-dos
revision: 1
activity_at: "2026-12-07T12:44:02Z"
title: 'less: Denial of Service vulnerability'
slug: 2026-12-less-dos
description: A vulnerability in the less utility allows a remote, anonymous attacker to conduct a Denial of Service attack.
date: "2026-12-07T12:44:02Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
products:
  - less
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Ein entfernter, anonymer Angreifer kann eine Schwachstelle in less ausnutzen, um einen Denial of Service Angriff durchzuführen.
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2023-1529
action_plan:
  hunt_leads:
    - lead: Identify execution of 'less' processes followed by abnormal resource consumption (CPU/memory spikes) or sudden process termination indicative of a crash.
      technique_id: T1499
      data_needed:
        - Process execution logs
        - System performance monitoring logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, anonymer Angreifer kann eine Schwachstelle in less ausnutzen, um einen Denial of Service Angriff durchzuführen.
---

## Overview

The BSI (German Federal Office for Information Security) has reported a vulnerability in the less utility that allows a remote, anonymous attacker to perform a Denial of Service attack. Technical details, such as affected versions or remediation steps, are not provided in the source.

## Impact

A remote, anonymous attacker can cause a Denial of Service on the affected system.

## Recommendation

Refer to the official security advisory from the BSI for updates regarding this vulnerability. The source provides no specific remediation or fixed version information.
