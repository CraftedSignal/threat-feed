---
brief_id: brief-2026-12-01-react-router-prototype-pollution-ghsa-qhgm-jj2j-75wj
event_id: brief-2026-12-01-react-router-prototype-pollution-ghsa-qhgm-jj2j-75wj
revision: 1
activity_at: "2026-12-01T09:42:40Z"
title: 'React Router: Prototype pollution via vendored turbo-stream deserializer (CVE-2026-139996)'
slug: 2026-12-react-router-prototype-pollution-ghsa-qhgm-jj2j-75wj
description: React Router contains a prototype pollution vulnerability in its data deserialization logic that may allow attackers to manipulate application behavior.
date: "2026-12-01T09:42:40Z"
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
  validation_status: test_defined
cpes:
  - cpe:2.3:a:remix_run:react_router:*:*:*:*:*:*:*:*
vendors:
  - remix-run
products:
  - react-router
product_versions:
  - product: react-router
    range: '>= 7.0.0, < 7.18.5'
  - product: react-router
    range: '>= 8.0.0, < 8.5.1'
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1565
    technique_name: Data Manipulation
    subtechnique_id: T1565.001
    subtechnique_name: Stored Data Manipulation
    evidence: Processing attacker-controlled serialized data through the affected decoder may interfere with application behavior, potentially compromising application integrity or availability.
    confidence_band: high
cves:
  - id: CVE-2026-139996
    cvss: 7.4
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-qhgm-jj2j-75wj
  - https://cveawg.mitre.org/api/cve/CVE-2026-139996
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify HTTP requests or application inputs that contain serialized data payloads targeting React Router data deserialization logic, specifically looking for unusual object property patterns indicative of prototype pollution attempts.
      technique_id: T1565
      data_needed:
        - Web application request logs
        - Application telemetry/stack traces
        - Input sanitization/validation logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Processing attacker-controlled serialized data through the affected decoder may interfere with application behavior, potentially compromising application integrity or availability.
  mitigation_plan:
    - priority: immediate
      action: Upgrade npm/react-router to version 7.18.5 or 8.5.1 as appropriate for the branch.
      evidence: This issue is fixed in versions 7.18.5 and 8.5.1.
  gaps:
    - No automated detection rule provided due to lack of specific exploit payload examples in the source.
---

## Overview

React Router (Framework mode) contains a prototype pollution vulnerability in its data deserialization logic due to the vendored 'turbo-stream' library. An attacker who can influence the serialized data processed by the affected decoder can manipulate the application's internal object structure, potentially compromising application integrity. This vulnerability is identified as CVE-2026-139996.

## Impact

Successful exploitation may allow an attacker to interfere with application behavior and potentially compromise application integrity or availability. The vulnerability is rated with a CVSS 3.1 base score of 7.4.

## Recommendation

- Update all instances of 'react-router' to version 7.18.5 or later to address affected 7.x.x branches.
- Update all instances of 'react-router' to version 8.5.1 or later to address affected 8.x.x branches.
