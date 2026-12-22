---
brief_id: brief-2026-12-22-agentic-framework-artifacts
event_id: brief-2026-12-22-agentic-framework-artifacts
revision: 1
activity_at: "2026-12-22T17:12:17Z"
title: Agentic Offensive Framework Artifacts on Host Systems
slug: 2026-12-agentic-framework-artifacts
description: This detection identifies host artifacts, file paths, and persistence mechanisms associated with the deployment or execution of agentic offensive frameworks including ARTEX, CyberStrike, CyberStrikeAI, and Cairn.
date: "2026-12-22T17:12:17Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Detection logic sourced from verified Elastic rule repository
tags:
  - endpoint
  - linux
  - windows
  - macos
  - agentic-frameworks
  - detection
affected_os:
  - Linux
  - Windows
  - macOS
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: This rule matches default names that agentic offensive frameworks leave behind, such as Cairn dispatch commands.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1543
    technique_name: Create or Modify System Process
    subtechnique_id: T1543.001
    subtechnique_name: Launch Agent
    evidence: CyberStrikeAI installs persistence using a LaunchAgent that imitates an Apple label.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1547
    technique_name: Boot or Logon Autostart Execution
    subtechnique_id: T1547.001
    subtechnique_name: Registry Run Keys / Startup Folder
    evidence: CyberStrike installs persistence via the CyberStrikeUpdate Run key value.
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1036
    technique_name: Masquerading
    subtechnique_id: T1036.005
    subtechnique_name: Match Legitimate Name or Location
    evidence: CyberStrikeAI uses a LaunchAgent that imitates an Apple system update label.
    confidence_band: high
references:
  - https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex
  - https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks
  - https://github.com/CyberStrikeus/CyberStrike
  - https://github.com/oritera/Cairn
  - https://github.com/AntiFox-AI/antifox
  - https://github.com/elastic/detection-rules/blob/main/rules/cross-platform/execution_agentic_framework_artifacts_on_host.toml
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy the detection rule for known agentic framework artifacts
      owner: Detection Engineering
      due: 48h
      evidence: The rule identifies default artifacts from several known agentic frameworks.
  hunt_leads:
    - lead: Search for persistent artifacts or unauthorized probe files on web servers and workstations
      technique_id: T1505.003
      data_needed:
        - File system events
        - Registry modifications
        - Process creation logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The rule notes probe files and markers as indicators of framework write access or execution.
---

## Overview

Detection of host-based artifacts associated with agentic offensive frameworks. These frameworks utilize default naming conventions for probe files, persistence mechanisms, and temporary storage that can be used to identify their presence on a host. The identified frameworks include ARTEX, AntiFox, CyberStrike, CyberStrikeAI, and Cairn. Match criteria include specific file paths, command-line strings, and registry keys derived from framework source code and public research.

## Impact

The presence of probe files, web shells, or persistence markers suggests an attacker has gained write access to a host, successfully executed framework components, or established long-term persistence. Frameworks like Cairn or CyberStrike installed on a workstation may indicate the host is being used as a controller or platform for further operations.

## Recommendation

- Deploy the provided detection logic to identify known framework artifacts across Windows, Linux, and macOS environments.
- Investigate matches by reviewing process command lines, parent process names, and associated registry or file modifications to determine the specific framework in use.
- Isolate hosts where web server processes have written framework artifacts or created web shells, and perform credential rotation.
- Exclude security research or red teaming infrastructure from this detection logic based on host.id to minimize false positives.
