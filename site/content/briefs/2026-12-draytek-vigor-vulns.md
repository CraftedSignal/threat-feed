---
brief_id: brief-2026-12-18-draytek-vigor-vulns
event_id: brief-2026-12-18-draytek-vigor-vulns
revision: 1
activity_at: "2026-12-18T14:42:54Z"
title: 'DrayTek Vigor: Remote arbitrary code execution and additional vulnerabilities'
slug: 2026-12-draytek-vigor-vulns
description: DrayTek Vigor devices are affected by multiple vulnerabilities that allow a remote, authenticated attacker to execute arbitrary code or conduct unspecified attacks.
date: "2026-12-18T14:42:54Z"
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
  likelihood: likely
qa_status:
  verdict: pass
vendors:
  - DrayTek
products:
  - Vigor
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5421
action_plan:
  priority: elevated
  immediate_actions:
    - action: Inventory all DrayTek Vigor devices in the network environment.
      owner: Infrastructure Team
    - action: Restrict administrative access to management interfaces to trusted internal networks only.
      owner: Network Security Team
  hunt_leads:
    - lead: Monitor authentication and management logs for suspicious logins or administrative configuration changes on Vigor devices.
      data_needed:
        - DrayTek management logs
        - VPN logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: An authenticated attacker is required to exploit the described vulnerabilities.
  mitigation_plan:
    - priority: medium_term
      action: Apply firmware patches as soon as they are released by the vendor.
      owner: Network Security Team
      evidence: The advisory indicates vulnerabilities exist in current software releases.
---

## Overview

The BSI has reported multiple vulnerabilities affecting DrayTek Vigor products. A remote, authenticated attacker can leverage these flaws to execute arbitrary code or perform other undisclosed operations on the affected devices.

## Impact

Successful exploitation allows authenticated remote attackers to achieve arbitrary code execution on targeted Vigor hardware.

## Recommendation

Inventory all DrayTek Vigor devices within the network infrastructure. Monitor the DrayTek security advisory portal for upcoming firmware updates and remediation instructions. Implement access controls to restrict management interfaces to authorized personnel only, minimizing the risk of exploitation by authenticated remote attackers.
