---
brief_id: brief-2026-12-11-linux-tunneling-detection
event_id: brief-2026-12-11-linux-tunneling-detection
revision: 1
activity_at: "2026-12-11T12:34:27Z"
title: 'Linux: Potential Command and Control Tunneling and Port Forwarding'
slug: 2026-12-linux-tunneling-detection
description: This detection identifies the usage of various Linux utilities commonly used for protocol tunneling and port forwarding to facilitate command and control, data exfiltration, or lateral movement.
date: "2026-12-11T12:34:27Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic sourced from official repository; implementation depends on endpoint telemetry availability.
tags:
  - Linux
  - Command and Control
  - Protocol Tunneling
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071
    technique_name: Application Layer Protocol
    evidence: Attackers can leverage tunneling and port forwarding techniques to bypass network defenses, establish hidden communication channels, and gain unauthorized access to internal resources, facilitating data exfiltration, lateral movement, and remote control.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1090
    technique_name: Proxy
    evidence: Attackers can leverage tunneling and port forwarding techniques to bypass network defenses, establish hidden communication channels, and gain unauthorized access to internal resources, facilitating data exfiltration, lateral movement, and remote control.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1572
    technique_name: Protocol Tunneling
    evidence: Attackers can leverage tunneling and port forwarding techniques to bypass network defenses, establish hidden communication channels, and gain unauthorized access to internal resources, facilitating data exfiltration, lateral movement, and remote control.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/command_and_control_linux_tunneling_and_port_forwarding.toml
  - https://blog.bitsadmin.com/living-off-the-foreign-land-windows-as-offensive-platform
  - https://book.hacktricks.xyz/generic-methodologies-and-resources/tunneling-and-port-forwarding
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
    - SOC
  immediate_actions:
    - action: Deploy EQL-based detection rule to monitor for tunneling utility execution from shells.
      owner: Detection Engineering
      due: 48h
      evidence: Official Elastic detection rule 6ee947e9-de7e-4281-a55d-09289bdf947e.
  hunt_leads:
    - lead: Review process logs for known tunneling utilities launched from interactive shell environments.
      technique_id: T1572
      data_needed:
        - process_creation events including CommandLine and ParentImage
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: Rule monitors for utilities such as socat, chisel, and ssh tunneling flags initiated by shell parents.
---

## Overview

This detection identifies the execution of common Linux network utilities when launched from a shell (such as bash, dash, sh, or zsh) with arguments indicative of tunneling or port forwarding. Adversaries use these techniques to bypass network defenses, establish hidden communication channels, and gain unauthorized access to internal resources.

## Detection Logic

The detection logic monitors process creation events for the following utilities:
- SSH (using tunneling flags such as -R, -L, -D, -w, or -J)
- sshuttle, socat, socat2
- chisel (client or server)
- iodine, iodined, dnscat, hans, ptunnel-ng, ssf, 3proxy, ngrok, wstunnel, gost, pivotnacci

## Recommendation

- Deploy this detection to monitor for suspicious command-line execution patterns.
- Investigate the context of flagged executions by identifying the parent process tree, active network connections, and the specific user context.
- Tune false positives by excluding known administrator or developer activity, preferably using a combination of user identity and verified command-line parameters.
- When a high-confidence alert triggers, isolate the affected host to prevent further lateral movement and inspect for backdoors or reverse shells.
