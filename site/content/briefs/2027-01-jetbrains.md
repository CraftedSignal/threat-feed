---
brief_id: brief-2027-01-02-jetbrains
event_id: brief-2027-01-02-jetbrains
revision: 1
activity_at: "2027-01-02T06:37:06Z"
title: JetBrains TeamCity vulnerabilities addressed in recent security updates
slug: 2027-01-jetbrains
description: JetBrains has released security updates for TeamCity addressing multiple vulnerabilities affecting versions prior to 2026.2.1 and 2026.1.5.
date: "2027-01-02T06:37:06Z"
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
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Checked against CCCS advisory AV26-1181.
tags:
  - vulnerability
  - software-update
  - patch
vendors:
  - JetBrains
products:
  - TeamCity
product_versions:
  - product: TeamCity
    range: < 2026.1.5
  - product: TeamCity
    range: < 2026.2.1
references:
  - https://cyber.gc.ca/en/alerts-advisories/jetbrains-security-advisory-av26-1181
  - https://www.jetbrains.com/privacy-security/issues-fixed/?product=TeamCity
  - https://blog.jetbrains.com/security/tag/security-bulletin/
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all deployed JetBrains TeamCity instances and verify their version numbers against branches prior to 2026.2.1 and 2026.1.5.
      owner: IT Operations
      due: 48h
      evidence: As of November 19, 2026, JetBrains is affected by vulnerabilities in TeamCity prior to 2026.2.1 and prior to 2026.1.5.
  mitigation_plan:
    - priority: immediate
      action: Upgrade TeamCity to version 2026.2.1 or later for the 2026.2 branch, and version 2026.1.5 or later for the 2026.1 branch.
      owner: IT Operations
      addresses: TeamCity vulnerabilities referenced in AV26-1181
      evidence: JetBrains TeamCity prior to 2026.2.1 and 2026.1.5.
  gaps:
    - Absence of CVE identifiers and detailed technical impact in the advisory.
---

## Overview

On November 19, 2026, the Canadian Centre for Cyber Security published advisory AV26-1181 regarding vulnerabilities affecting JetBrains TeamCity. The advisory covers TeamCity versions prior to 2026.2.1 and versions prior to 2026.1.5. No specific CVE identifiers or technical exploit details were provided in the advisory text.

## Recommendation

Administrators and users managing JetBrains TeamCity instances should review the vendor security advisories and apply the necessary updates to secure their environments.

- Upgrade TeamCity to version 2026.2.1 or later to address vulnerabilities affecting the 2026.2 branch.
- Upgrade TeamCity to version 2026.1.5 or later to address vulnerabilities affecting the 2026.1 branch.
- Review JetBrains Fixed Security Advisories at https://www.jetbrains.com/privacy-security/issues-fixed/?product=TeamCity.
