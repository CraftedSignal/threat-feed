---
brief_id: brief-2026-12-15-macos-dylib-injection
event_id: brief-2026-12-15-macos-dylib-injection
revision: 1
activity_at: "2026-12-15T17:34:43Z"
title: 'macOS: Dynamic library injection via process environment variables'
slug: 2026-12-macos-dylib-injection
description: This detection identifies the use of environment variables such as DYLD_INSERT_LIBRARIES or LD_PRELOAD to inject unauthorized shared libraries into processes on macOS.
date: "2026-12-15T17:34:43Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
tags:
  - macos
  - defense-evasion
  - persistence
  - privilege-escalation
affected_os:
  - macos
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1574
    technique_name: Hijack Execution Flow
    subtechnique_id: T1574.006
    subtechnique_name: Dynamic Linker Hijacking
    evidence: A threat actor may use this technique to load a malicious shared library for persistence, privilege escalation, and defense evasion.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/defense_evasion_dylib_injection_via_env_vars.toml
  - https://wojciechregula.blog/post/learn-xpc-exploitation-part-3-code-injections/
  - https://attack.mitre.org/techniques/T1574/006/
action_plan:
  hunt_leads:
    - lead: Search process creation logs for the presence of DYLD_INSERT_LIBRARIES or LD_PRELOAD environment variables, then filter for libraries loaded from non-standard or unauthorized directories.
      technique_id: T1574
      data_needed:
        - process.env_vars
        - process.name
        - process.args
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: A threat actor may use this technique to load a malicious shared library for persistence, privilege escalation, and defense evasion.
---

## Overview
Detects the use of process environment variables (DYLD_INSERT_LIBRARIES or LD_PRELOAD) to inject a shared library into a binary at or prior to execution. A threat actor may use this technique to load a malicious shared library for persistence, privilege escalation, and defense evasion.

## Attack Chain
1. Modification of process environment variables for a target application.
2. Execution of the target process with malicious environment variables.
3. Injection and loading of a shared library into the process address space.

## Impact
Threat actors may abuse this technique to hook application functionality, steal credentials, intercept keystrokes, or execute malicious code within trusted processes.

## Recommendation
- Enable environment variable capture in Elastic Defend by setting the advanced configuration 'mac.advanced.capture_env_vars' to 'DYLD_INSERT_LIBRARIES,LD_PRELOAD'.
- Utilize the provided detection logic to identify unauthorized library loads from non-trusted sources.
