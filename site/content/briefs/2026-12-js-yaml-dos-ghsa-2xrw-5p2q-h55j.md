---
brief_id: brief-2026-12-31-js-yaml-dos-ghsa-2xrw-5p2q-h55j
event_id: brief-2026-12-31-js-yaml-dos-ghsa-2xrw-5p2q-h55j
revision: 1
activity_at: "2026-12-31T18:38:06Z"
title: nodeca js-yaml Uncontrolled Resource Consumption (CVE-2026-162278)
slug: 2026-12-js-yaml-dos-ghsa-2xrw-5p2q-h55j
description: The js-yaml library is vulnerable to memory exhaustion and process crashes when parsing YAML documents with crafted alias-heavy mapping keys, enabling denial-of-service attacks.
date: "2026-12-31T18:38:06Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:nodeca:js_yaml:*:*:*:*:*:*:*:*
has_poc: true
vendors:
  - nodeca
products:
  - js-yaml
product_versions:
  - product: js-yaml
    range: '>= 3.0.0, < 3.15.3'
  - product: js-yaml
    range: '>= 4.0.0, < 4.3.3'
mitre_ttps:
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1499.001
    technique_name: OS Exhaustion Flood
    evidence: A crafted YAML document can use repeated alias references to a large scalar in multiple sequence keys, causing quadratic string-join work and retaining very large property names... Services that parse attacker-controlled YAML with safeLoad() in version 3 or load() in version 4 can trigger V8 heap exhaustion and terminate the process with an uncatchable fatal error.
    confidence_band: high
cves:
  - id: CVE-2026-162278
    cvss: 7.5
    epss: 0.01059
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-2xrw-5p2q-h55j
  - https://cveawg.mitre.org/api/cve/CVE-2026-162278
action_plan:
  priority: elevated
  hunt_leads:
    - lead: 'Identify Node.js applications experiencing process termination (exit code 134) or recurrent ''FATAL ERROR: JavaScript heap out of memory'' errors. Cross-reference process crash logs with application input ingestions involving YAML parsing modules to detect malicious payloads containing flat sequence keys with repeated alias references.'
      technique_id: T1499.001
      data_needed:
        - process_event
        - stdout_stderr_logs
        - application_input_logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A crafted YAML document can use repeated alias references to a large scalar in multiple sequence keys, causing quadratic string-join work and retaining very large property names... Services that parse attacker-controlled YAML with safeLoad() in version 3 or load() in version 4 can trigger V8 heap exhaustion and terminate the process with an uncatchable fatal error.
  mitigation_plan:
    - priority: immediate
      action: Upgrade js-yaml to version 3.15.3 or 4.3.3 or later on all affected applications.
      evidence: This issue is fixed in versions 3.15.3 and 4.3.3.
  gaps:
    - Need to identify all internal services using npm/js-yaml and determine if they process untrusted YAML from external users.
---

## Overview

js-yaml, a widely used JavaScript YAML parser, is susceptible to an uncontrolled resource consumption vulnerability (CVE-2026-162278). The issue resides in the storeMappingPair() function, which fails to limit the number or total length of elements when processing sequence mapping keys. While the library includes existing mitigations for nested arrays, it does not correctly limit repeated alias references within flat array keys. By using crafted YAML documents with alias fan-out in mapping keys, an attacker can trigger quadratic memory and CPU amplification, leading to V8 heap exhaustion and an uncatchable fatal process crash.

## Impact

Services processing attacker-controlled YAML input via load() (version 4) or safeLoad() (version 3) are vulnerable. Successful exploitation results in a total denial-of-service. The crash is an uncatchable V8 fatal error (exit 134), preventing the application from handling the malicious input via standard try/catch blocks. Observed testing shows amplification factors exceeding 500x to 3,500x, where a ~1 MB document can consume enough heap to terminate the host process.

## Recommendation

- Upgrade to js-yaml version 3.15.3 or 4.3.3 or later to incorporate the patch addressing complex-key normalization budget limits.
- For environments unable to patch, restrict the size of incoming YAML payloads and validate that input documents do not contain deeply nested structures or excessive alias definitions before passing them to the parser.
