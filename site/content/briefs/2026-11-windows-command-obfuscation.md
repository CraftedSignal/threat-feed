---
brief_id: brief-2026-11-30-windows-command-obfuscation
event_id: brief-2026-11-30-windows-command-obfuscation
revision: 1
activity_at: "2026-11-30T18:04:41Z"
title: Windows Command Obfuscation via Environment Variable Substrings
slug: 2026-11-windows-command-obfuscation
description: This detection identifies Windows command-line obfuscation using environment variable substring expansion, a technique used to dynamically build and hide malicious commands at runtime.
date: "2026-11-30T18:04:41Z"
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
  validation_status: Detection logic verified against standard Windows CLI syntax.
tags:
  - defense-evasion
  - obfuscation
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1027
    technique_name: Obfuscated Files or Information
    subtechnique_id: T1027.010
    subtechnique_name: Command Obfuscation
    evidence: Detects command obfuscation by using a technique to build a target command using character indexes from environment variables.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_command_obfuscation_with_environment_variable_substrings.yml
rules:
  - title: Detect Windows Command Obfuscation via Environment Variable Substrings
    description: Detects command-line executions that use the Windows environment variable substring expansion syntax (:~). This technique is commonly used to build commands dynamically and evade static detection.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
    techniques:
      - T1027.010
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the Sigma detection rule to monitor for command-line executions containing :~
      owner: Detection Engineering
      due: 48h
      evidence: Detection rule derived from Splunk ES content based on common EDR process telemetry.
  hunt_leads:
    - lead: Identify rare parent-child process relationships associated with command-line arguments containing :~
      technique_id: T1027.010
      data_needed:
        - ParentImage
        - Image
        - CommandLine
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Malware frameworks like Cobalt Strike utilize obfuscation to hide initial execution.
---

## Overview

Command obfuscation is a technique used by various malware families, including Cobalt Strike and Meterpreter, to evade signature-based detection. By using the Windows command prompt :~ syntax, attackers can extract substrings from environment variable values to construct commands on the fly. This behavior hides the true intent of the command from simple static analysis.

## Impact

Obfuscated commands allow adversaries to execute malicious payloads or secondary stages while bypassing basic security controls that monitor for specific process-creation command-line arguments.

## Recommendation

- Deploy EDR telemetry ingestion to capture process-creation logs including the full command-line arguments.
- Monitor for process executions containing the character sequence :~, which is indicative of environment variable substring expansion in Windows.
- Baseline common administrative and maintenance scripts to identify and whitelist legitimate uses of environment variable manipulation to reduce false positives.
