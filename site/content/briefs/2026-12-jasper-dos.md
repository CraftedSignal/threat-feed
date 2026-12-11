---
brief_id: brief-2026-12-11-jasper-dos
event_id: brief-2026-12-11-jasper-dos
revision: 1
activity_at: "2026-12-11T13:06:59Z"
title: 'JasPer: Multiple denial of service vulnerabilities'
slug: 2026-12-jasper-dos
description: Multiple vulnerabilities in the JasPer library allow a remote, anonymous attacker to cause a denial of service.
date: "2026-12-11T13:06:59Z"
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
products:
  - JasPer
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in JasPer ausnutzen, um einen Denial of Service Angriff durchzuführen.
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2024-0284
action_plan:
  hunt_leads:
    - lead: Identify applications or processes utilizing the JasPer library that exhibit anomalous crashes, service restarts, or high CPU consumption patterns consistent with exploitation of vulnerabilities.
      technique_id: T1499
      data_needed:
        - Process crash logs
        - Application error logs
        - System service heartbeat logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, anonymer Angreifer kann mehrere Schwachstellen in JasPer ausnutzen, um einen Denial of Service Angriff durchzuführen.
---

## Overview
Multiple vulnerabilities have been identified in the JasPer image processing library, which can be exploited by a remote, anonymous attacker to perform a denial of service attack. The advisory does not specify affected versions or remediation steps.

## Impact
Successful exploitation allows a remote, anonymous attacker to trigger a denial of service condition.

## Recommendation
Monitor official vendor and maintainer channels for further information regarding affected versions and security updates.
