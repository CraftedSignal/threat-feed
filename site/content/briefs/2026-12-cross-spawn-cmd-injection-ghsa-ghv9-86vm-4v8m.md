---
brief_id: brief-2026-12-01-cross-spawn-cmd-injection-ghsa-ghv9-86vm-4v8m
event_id: brief-2026-12-01-cross-spawn-cmd-injection-ghsa-ghv9-86vm-4v8m
revision: 1
activity_at: "2026-12-01T09:41:54Z"
title: 'cross-spawn: Command injection on Windows when spawning batch files (CVE-2026-137199)'
slug: 2026-12-cross-spawn-cmd-injection-ghsa-ghv9-86vm-4v8m
description: The cross-spawn Node.js library is vulnerable to command injection on Windows due to insufficient escaping when spawning batch files, allowing untrusted input to execute arbitrary commands.
date: "2026-12-01T09:41:54Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: very likely
qa_status:
  verdict: pass
cpes:
  - cpe:2.3:a:npm:cross_spawn:*:*:*:*:*:*:*:*
tags:
  - CVE-2026-137199
  - critical
  - command-injection
vendors:
  - npm
products:
  - cross-spawn
product_versions:
  - product: cross-spawn
    range: < 6.0.7
  - product: cross-spawn
    range: '>= 7.0.0, < 7.1.0'
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059.003
    technique_name: Windows Command Shell
    evidence: A crafted argument could break out of its quotes and execute arbitrary commands through npm.cmd, globally installed package shims, or user batch files.
cves:
  - id: CVE-2026-137199
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-ghv9-86vm-4v8m
  - https://cveawg.mitre.org/api/cve/CVE-2026-137199
action_plan:
  priority: immediate_escalation
  hunt_leads:
    - lead: Identify parent processes (e.g., node.exe) spawning cmd.exe where the command line contains suspicious shell metacharacters such as '&', '|', '!', or '%', especially when invoking batch files (.bat or .cmd).
      technique_id: T1059.003
      data_needed:
        - Process Command Line
        - Parent Process Name
        - Process Name
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: A crafted argument could break out of its quotes and execute arbitrary commands through npm.cmd, globally installed package shims, or user batch files.
  mitigation_plan:
    - priority: immediate
      action: Upgrade npm/cross-spawn to version 6.0.7 or 7.1.0
      evidence: This is fixed in 7.1.0 and 6.0.7.
  gaps:
    - No Sigma rules available to detect injection attempts through cross-spawn due to the library's role as an application-layer dependency.
---

## Overview

cross-spawn, a library for spawning processes in Node.js, contains a critical vulnerability (CVE-2026-137199) that allows command injection on Windows. When spawning non-executable files like batch files (.bat, .cmd), the library incorrectly handles argument escaping. This permits attackers to escape quotes, bypass batch file detection via trailing dots or spaces, and trigger unexpected environment variable expansion (e.g., %VAR% or !VAR!). This behavior occurs because cross-spawn failed to account for double-parsing by cmd.exe when executing batch files outside the node_modules/.bin directory.

## Impact

Attackers can achieve arbitrary command execution by passing crafted, untrusted arguments to processes spawned via cross-spawn on Windows. The vulnerability affects npm.cmd, global package shims, and user-defined batch files. Platform-native executables (.exe) and use of the options.shell mode are not affected.

## Recommendation

- Upgrade npm/cross-spawn to version 6.0.7 or 7.1.0 or later to implement enhanced argument escaping, neutralized environment variable expansion, and strict input validation.
- Validate all untrusted input passed as arguments to commands.
- Call executables directly where possible, rather than invoking them through batch files.
