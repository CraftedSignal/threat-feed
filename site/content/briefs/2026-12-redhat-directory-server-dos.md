---
brief_id: brief-2026-12-09-redhat-directory-server-dos
event_id: brief-2026-12-09-redhat-directory-server-dos
revision: 1
activity_at: "2026-12-09T15:59:16Z"
title: Red Hat Directory Server denial of service vulnerability
slug: 2026-12-redhat-directory-server-dos
description: A remote, unauthenticated attacker can exploit a vulnerability in Red Hat Directory Server to perform a denial of service attack.
date: "2026-12-09T15:59:16Z"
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
vendors:
  - Red Hat
products:
  - Red Hat Directory Server
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1498
    technique_name: Network Denial of Service
    evidence: Ein entfernter, anonymer Angreifer kann eine Schwachstelle in Red Hat Directory Server ausnutzen, um einen Denial of Service Angriff durchzuführen.
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5099
action_plan:
  hunt_leads:
    - lead: Identify patterns of anomalous connection spikes or abnormal traffic volumes directed at Red Hat Directory Server instances originating from anonymous or external network segments that correlate with service availability degradation or service restart events.
      technique_id: T1498
      data_needed:
        - Network flow logs
        - Directory Server access and error logs
        - System service management logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Ein entfernter, anonymer Angreifer kann eine Schwachstelle in Red Hat Directory Server ausnutzen, um einen Denial of Service Angriff durchzuführen.
---

## Overview
A vulnerability has been identified in Red Hat Directory Server that allows a remote, unauthenticated attacker to cause a denial of service condition.

## Impact
Successful exploitation allows a remote attacker to trigger a denial of service on the affected service.

## Recommendation
Monitor official Red Hat security advisories for remediation information, as specific fixed versions or patch details are not currently provided by the source.
