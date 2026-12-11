---
brief_id: brief-2026-12-08-siemens-scalance-dos
event_id: brief-2026-12-08-siemens-scalance-dos
revision: 1
activity_at: "2026-12-08T15:57:10Z"
title: 'Siemens SCALANCE LPE9403 and LPE9423: Multiple vulnerabilities allow denial of service'
slug: 2026-12-siemens-scalance-dos
description: Multiple vulnerabilities in Siemens SCALANCE LPE9403 and LPE9423 devices allow an attacker in an adjacent network to trigger a denial of service condition.
date: "2026-12-08T15:57:10Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: no_atomic_mapping
vendors:
  - Siemens
products:
  - SCALANCE LPE9403
  - SCALANCE LPE9423
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1498
    technique_name: Network Denial of Service
    evidence: Ein Angreifer aus einem angrenzenden Netzwerk kann mehrere Schwachstellen in Siemens SCALANCE LPE9403 und LPE9423 ausnutzen, um einen Denial of Service Angriff durchzuführen.
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5079
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify anomalous volume or malformed traffic patterns targeting Siemens SCALANCE LPE9403/LPE9423 devices originating from adjacent network segments.
      technique_id: T1498
      data_needed:
        - Network flow logs
        - IDS/IPS traffic alerts
        - Device availability/uptime telemetry
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Ein Angreifer aus einem angrenzenden Netzwerk kann mehrere Schwachstellen in Siemens SCALANCE LPE9403 und LPE9423 ausnutzen, um einen Denial of Service Angriff durchzuführen.
  mitigation_plan:
    - priority: immediate
      action: Implement strict network segmentation to restrict traffic between adjacent networks and the affected SCALANCE devices
      evidence: The source identifies the exploit vector as coming from an adjacent network.
  gaps:
    - No specific CVE identifiers are available in the source to track remediation progress.
---

## Overview

Siemens has disclosed multiple vulnerabilities affecting SCALANCE LPE9403 and LPE9423 industrial communication products. An attacker located in an adjacent network can exploit these vulnerabilities to cause a denial of service condition.

## Impact

Successful exploitation of these vulnerabilities leads to a denial of service, potentially resulting in the loss of communication and control for affected industrial devices.

## Recommendation

At this time, Siemens has not provided specific patch details or remediation steps for these vulnerabilities. Detection engineers should monitor the vendor's security portal for upcoming advisories and recommended software updates. Until a fix is available, maintain network segmentation to restrict access to these devices from untrusted or unauthorized adjacent networks.
