---
brief_id: brief-2026-12-17-sonicwall-email-security
event_id: brief-2026-12-17-sonicwall-email-security
revision: 1
activity_at: "2026-12-17T17:02:57Z"
title: 'SonicWall Email Security: Multiple vulnerabilities'
slug: 2026-12-sonicwall-email-security
description: SonicWall has identified multiple vulnerabilities affecting Email Security appliances that require an upgrade to version 10.0.37.8833 or later.
date: "2026-12-17T17:02:57Z"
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
vendors:
  - SonicWall
products:
  - Email Security
product_versions:
  - product: Email Security
    range: < 10.0.37.8833
references:
  - https://cyber.gc.ca/en/alerts-advisories/sonicwall-security-advisory-av26-1277
  - https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0023
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Update all SonicWall Email Security appliances to firmware 10.0.37.8833 or later
      owner: IT Operations
      due: 48h
      evidence: Prior to 10.0.37.8833
  mitigation_plan:
    - priority: immediate
      action: Upgrade affected Email Security appliances to 10.0.37.8833
      owner: IT Operations
      addresses: Multiple vulnerabilities in Email Security
      evidence: Prior to 10.0.37.8833
---

## Overview

SonicWall has released a security advisory concerning multiple vulnerabilities in the Email Security product line, including hardware appliances (5000, 5050, 7000, 7050, 9000) and virtual instances (VMWare and Hyper-V). All firmware versions prior to 10.0.37.8833 are affected. The vendor has not yet detailed the specific nature of these vulnerabilities, citing them as multiple issues within the Capture ATP Console.

## Recommendation

- Administrators should immediately inventory all SonicWall Email Security appliances to identify versions below 10.0.37.8833.
- Apply the firmware update to version 10.0.37.8833 or later as recommended by the vendor.
- Monitor the SonicWall PSIRT advisory portal for additional technical details as they are released.
