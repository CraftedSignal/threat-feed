---
brief_id: brief-2026-12-12-go-openapi-swag-yaml-dos-ghsa-hwp8-w8pv-xq8f
event_id: brief-2026-12-12-go-openapi-swag-yaml-dos-ghsa-hwp8-w8pv-xq8f
revision: 1
activity_at: "2026-12-12T01:08:58Z"
title: 'go-openapi swag: YAMLToJSON uncontrolled resource consumption (CVE-2026-85280)'
slug: 2026-12-go-openapi-swag-yaml-dos-ghsa-hwp8-w8pv-xq8f
description: The go-openapi swag library is vulnerable to a denial-of-service attack due to inefficient YAML anchor and alias expansion in the YAMLToJSON function.
date: "2026-12-12T01:08:58Z"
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
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:go_openapi:swag:*:*:*:*:*:*:*:*
vendors:
  - go-openapi
products:
  - swag
product_versions:
  - product: swag
    range: <= 0.27.0
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499
    technique_name: Endpoint Denial of Service
    evidence: An unauthenticated remote attacker who can get a YAML document parsed by YAMLToJSON (directly, or via any go-openapi/go-swagger consumer that validates or imports specs) can crash the serving process with a single request.
    confidence_band: high
cves:
  - id: CVE-2026-85280
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-hwp8-w8pv-xq8f
  - https://cveawg.mitre.org/api/cve/CVE-2026-85280
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify HTTP requests containing YAML payloads that trigger process termination (non-zero exit codes or sudden service unavailability) specifically in applications utilizing go-openapi/swag, by correlating abrupt process restarts with incoming traffic containing recursive YAML structures.
      technique_id: T1499
      data_needed:
        - Web application server access logs
        - Process exit status logs
        - Application crash dump or telemetry
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: An unauthenticated remote attacker who can get a YAML document parsed by YAMLToJSON (directly, or via any go-openapi/go-swagger consumer that validates or imports specs) can crash the serving process with a single request.
  mitigation_plan:
    - priority: immediate
      action: Upgrade go-openapi/swag to version 0.27.1 or later
      evidence: This issue is fixed in 0.27.1.
  gaps:
    - None identified
---

## Overview

The go-openapi swag library provides utility packages for go-openapi projects. A vulnerability exists in the `yamlutils.YAMLToJSON` function where YAML anchor and alias references are processed by re-walking and re-expanding the node tree on every reference without memoizing resolved aliases. This allows a specially crafted YAML document to trigger exponential resource consumption, similar to a 'billion laughs' attack. An unauthenticated attacker can submit a compact YAML document that forces the parser to exhaust resources, resulting in a fatal runtime error and process termination.

## Impact

Successful exploitation leads to a denial-of-service (DoS) condition. Because the crash results in a fatal runtime error, it cannot be recovered within the process, leading to the termination of all in-flight requests being handled by the process, not just the malicious request. This affects any service using `swag` for YAML parsing.

## Recommendation

Upgrade `go-openapi/swag` to version 0.27.1 or later to address the vulnerable `yamlutils.YAMLToJSON` implementation.
