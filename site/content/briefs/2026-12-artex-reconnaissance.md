---
brief_id: brief-2026-12-15-artex-reconnaissance
event_id: brief-2026-12-15-artex-reconnaissance
revision: 1
activity_at: "2026-12-15T16:18:58Z"
title: 'Agentic Offensive Frameworks: Detection of ARTEX Reconnaissance via Command Line'
slug: 2026-12-artex-reconnaissance
description: This analytic detects the ARTEX offensive framework using long, pipe-separated command-line regular expressions to discover sensitive data and permissions.
date: "2026-12-15T16:18:58Z"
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
  validation_status: Detection rule validated based on logic provided in the source.
tags:
  - credential-access
  - discovery
  - execution
  - agentic-frameworks
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059.001
    technique_name: PowerShell
    evidence: This analytic detects Windows command shell or PowerShell command lines.
    confidence_band: high
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1087
    technique_name: Account Discovery
    evidence: Agentic offensive frameworks such as ARTEX pass long regular expression alternations on the command line to search environment variables, files and access control lists for secrets and writable objects.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552
    technique_name: Unsecured Credentials
    evidence: Agentic offensive frameworks such as ARTEX pass long regular expression alternations on the command line to search environment variables, files and access control lists for secrets and writable objects.
    confidence_band: high
references:
  - https://attack.mitre.org/techniques/T1059/001/
  - https://attack.mitre.org/techniques/T1059/003/
  - https://attack.mitre.org/techniques/T1087/
  - https://attack.mitre.org/techniques/T1552/
  - https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_process_command_line_credential_and_permission_keywords.yml
rules:
  - title: Detect Windows Command Line Credential And Permission Keywords
    description: Detects command lines from PowerShell or cmd.exe containing four or more pipe-separated segments, with three or more segments matching sensitive keywords indicative of automated enumeration by frameworks like ARTEX.
    platform: sigma
    severity: medium
    tactics:
      - execution
    techniques:
      - T1059.001
      - T1059.003
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy the detection rule to the SIEM to identify potential ARTEX reconnaissance activity.
      owner: Detection Engineering
      due: 48h
      evidence: Content defines this as a detection strategy for agentic offensive frameworks.
  hunt_leads:
    - lead: Identify PowerShell or cmd.exe processes with high-entropy or pipe-delimited keyword lists in the command line.
      technique_id: T1059
      data_needed:
        - ProcessCommandLine
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: ARTEX uses long, pipe-separated regular expression alternations to search for secrets.
  mitigation_plan:
    - priority: short_term
      action: Restrict execution of unauthorized PowerShell or command shell scripts in sensitive environments.
      owner: IT Operations
      addresses: T1059.001
      evidence: Frameworks rely on shell execution to perform reconnaissance.
---

## Overview

The ARTEX agentic offensive framework performs automated reconnaissance by executing PowerShell or cmd.exe command lines containing long, pipe-separated regular expression alternations. These commands are designed to search environment variables, files, and Access Control Lists (ACLs) for secrets and writable objects. This detection monitors for command lines with at least four pipe-separated terms where at least three match predefined sensitive keywords such as password, token, or access_key.

## Impact

Successful execution of these commands indicates an adversary is actively performing automated credential discovery and permissions enumeration on a compromised host.

## Recommendation

Deploy the provided logic to your SIEM to monitor for high-entropy or keyword-dense command lines. Review findings alongside other ARTEX-related telemetry for the same host and user. Filter legitimate administrative auditing or security tooling by parent process or user identity.
