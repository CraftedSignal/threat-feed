---
brief_id: brief-2026-11-29-csc-compilation
event_id: brief-2026-11-29-csc-compilation
revision: 1
activity_at: "2026-11-29T02:47:10Z"
title: Detecting .NET csc.exe Runtime Compilation
slug: 2026-11-csc-compilation
description: This analytic detects the use of the .NET compiler (csc.exe) to compile code at runtime, a technique used by adversaries to evade detection.
date: "2026-11-29T02:47:10Z"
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
tags:
  - defense-evasion
  - endpoint
vendors:
  - Microsoft
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1027
    technique_name: Obfuscated Files or Information
    subtechnique_id: T1027.004
    subtechnique_name: Compile After Delivery
    evidence: Adversaries and malware often use this technique to evade detection by compiling malicious code at runtime.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/csc_net_on_the_fly_compilation.yml
  - https://app.any.run/tasks/ad4c3cda-41f2-4401-8dba-56cc2d245488/
  - https://tccontre.blogspot.com/2019/06/maicious-macro-that-compile-c-code-as.html
rules:
  - title: CSC Net On The Fly Compilation
    description: Detects csc.exe command-line patterns (using /noconfig, /fullpaths, and @) associated with on-the-fly compilation of malicious .NET code.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
    techniques:
      - T1027.004
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview

The .NET compiler (csc.exe) is used by adversaries to perform on-the-fly compilation of potentially malicious .NET code. This technique allows attackers to compile malicious code at runtime to evade static detection controls.

## Attack Chain

Adversaries and malware utilize csc.exe to compile malicious source code directly on the target endpoint at runtime.

## Impact

If confirmed malicious, this activity could allow attackers to execute arbitrary code, potentially leading to system compromise, data exfiltration, or further lateral movement within the network.

## Recommendation

- Deploy the detection analytic targeting csc.exe executions containing the parameters /noconfig, /fullpaths, and @.
- Ensure Endpoint Detection and Response (EDR) agents capture process GUID, process name, parent process metadata, and complete command-line executions.
- Map logs to the Endpoint data model using the Splunk Common Information Model (CIM) to support detection.
