---
brief_id: brief-2026-11-30-msbuild-script-spawn
event_id: brief-2026-11-30-msbuild-script-spawn
revision: 1
activity_at: "2026-11-30T17:30:46Z"
title: 'Microsoft MSBuild: Suspicious child process spawning by script hosts'
slug: 2026-11-msbuild-script-spawn
description: This detection analytic identifies suspicious process lineage where MSBuild.exe is spawned by Windows Script Host processes, a technique used by adversaries for proxy execution.
date: "2026-11-30T17:30:46Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - defense-evasion
  - execution
  - msbuild
  - scripting
vendors:
  - Microsoft
products:
  - MSBuild
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1127
    technique_name: Trusted Developer Utilities Proxy Execution
    subtechnique_id: T1127.001
    subtechnique_name: MSBuild
    evidence: Adversaries often leverage MSBuild, a trusted developer utility, for proxy execution to run malicious code or payloads while evading security controls.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/msbuild_suspicious_spawned_by_script_process.yml
  - https://app.any.run/tasks/dc93ee63-050c-4ff8-b07e-8277af9ab939/
rules:
  - title: Detect MSBuild Spawned By Script Hosts
    description: Detects MSBuild.exe being spawned by cscript.exe or wscript.exe, which is indicative of proxy execution of malicious code.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
      - execution
    techniques:
      - T1127.001
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
  immediate_actions:
    - action: Deploy the provided Sigma rule to detect MSBuild execution by script hosts.
      owner: Detection Engineering
      due: 48h
  hunt_leads:
    - lead: Identify rare parent-child relationships where script interpreters execute developer tools.
      technique_id: T1127.001
      data_needed:
        - Sysmon Event ID 1
        - Windows Security Event ID 4688
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: The detection leverages Endpoint Detection and Response (EDR) telemetry, focusing on process creation events where MSBuild is a child of script hosts.
---

## Overview

The detection analytic identifies instances where MSBuild.exe is spawned as a child process by Windows Script Host processes (wscript.exe or cscript.exe). MSBuild is a trusted developer utility that can be abused by attackers to execute malicious code or payloads in a manner that evades traditional security controls. This behavior is typically not observed in legitimate development workflows.

## Impact

Successful exploitation of this technique allows for unauthorized code execution on the host, potentially leading to system compromise, further malware installation, or persistence mechanisms.

## Recommendation

Integrate Endpoint Detection and Response (EDR) telemetry to monitor process creation events. Implement the following analytic logic to identify the described process lineage in your SIEM or EDR platform. Ensure that command-line logging is enabled to facilitate incident response and investigation of identified events.
