---
brief_id: brief-2026-12-25-wolfssl-vulnerabilities
event_id: brief-2026-12-25-wolfssl-vulnerabilities
revision: 1
activity_at: "2026-12-25T07:09:25Z"
title: 'wolfSSL: Client certificate authentication bypass and memory corruption vulnerabilities'
slug: 2026-12-wolfssl-vulnerabilities
description: Researcher Abhinav Agarwal reported that wolfSSL versions 5.9.4 and earlier contain client certificate authentication bypasses and out-of-bounds write vulnerabilities for which the vendor has released fixes without assigning CVE identifiers.
date: "2026-12-25T07:09:25Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "3"
  rating: B3
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Content represents researcher disclosure; requires verification against vendor repository updates.
tags:
  - vulnerability
  - network-security
vendors:
  - wolfSSL
products:
  - wolfSSL
product_versions:
  - product: wolfSSL
    range: <= 5.9.4
references:
  - https://seclists.org/oss-sec/2026/q4/1329
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Development Team
  immediate_actions:
    - action: Inventory all applications and services utilizing the wolfSSL library to identify versions 5.9.4 or earlier.
      owner: IT Operations
      due: 72h
      evidence: Researcher report identifies wolfSSL versions 5.9.4 and earlier as affected.
    - action: Update wolfSSL to the version currently on the vendor's master branch.
      owner: Development Team
      due: Next maintenance window
      evidence: Source states vulnerabilities were fixed on the master branch.
  hunt_leads:
    - lead: Monitor for authentication failures or unexpected crashes in applications using wolfSSL, specifically when processing client certificate handshake requests.
      data_needed:
        - Application logs
        - Error reports
      priority: medium
      confidence: low
      disposition: hunt_now
      evidence: Source identifies client certificate authentication bypasses and out-of-bounds writes.
---

## Overview

Independent researcher Abhinav Agarwal disclosed multiple security vulnerabilities affecting wolfSSL versions 5.9.4 and earlier. The identified issues include client certificate authentication bypasses and out-of-bounds write vulnerabilities. The vendor has applied fixes to the master branch but has stated that it does not intend to issue CVE identifiers for these findings, as it does not categorize these remediated issues as security incidents. The disclosure also highlights potential FIPS 140-3 non-conformance within validated wolfCrypt modules.

## Recommendation

- Audit all applications utilizing wolfSSL 5.9.4 or earlier to identify if they perform client certificate authentication.
- Coordinate with internal engineering teams to update the wolfSSL library to the current master branch version, which contains the fixes provided by the vendor.
- Given the lack of CVE identifiers, track updates via the vendor's GitHub master branch to ensure current deployments incorporate these patches.
- Review wolfCrypt module integration to verify FIPS 140-3 requirements against the current version in use.
