---
brief_id: brief-2026-12-15-macos-tampering
event_id: brief-2026-12-15-macos-tampering
revision: 1
activity_at: "2026-12-15T17:34:49Z"
title: 'macOS: Unauthorized security software unload or tampering'
slug: 2026-12-macos-tampering
description: Adversaries with administrative rights may attempt to disable security software, EDR tools, or telemetry agents on macOS using launchctl or vendor-specific command-line utilities to bypass detection.
date: "2026-12-15T17:34:49Z"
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
  - defense-evasion
  - macos
  - endpoint
affected_os:
  - macOS
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1562
    technique_name: Impair Defenses
    subtechnique_id: T1562.001
    subtechnique_name: Disable or Modify Tools
    evidence: Adversaries disable these tools prior to deploying payloads or performing actions on objective in order to avoid detection and prevention.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/defense_evasion_security_software_unload_via_launchctl.toml
  - https://attack.mitre.org/techniques/T1562/001/
  - https://www.loobins.io/binaries/launchctl/
rules:
  - title: Third-Party Security Software Unload or Tamper via Launchctl
    description: Identifies attempts to unload, boot out or disable the launch daemons and agents of third-party security software via launchctl or vendor command-line utilities, excluding known management agents.
    platform: sigma
    severity: high
    tactics:
      - defense_evasion
    techniques:
      - T1562.001
    data_sources:
      - process_creation
      - macos
rules_count: 1
---

## Overview
Adversaries with administrative access on macOS may attempt to disable EDR sensors, antivirus agents, and endpoint telemetry or device-control tools before performing actions on objective. This activity involves using 'launchctl' to unload or boot out launch daemons, or leveraging vendor-specific command-line utilities (e.g., mdatp, falconctl, sentinelctl) to disable protection features. 

## Attack Chain
Adversaries typically use 'launchctl' or specific vendor binaries to interact with security services. Administrative privileges (such as sudo) are generally required to successfully execute these commands.

## Impact
Unauthorized tampering results in the loss of endpoint visibility and security protection, potentially allowing an adversary to operate without detection.

## Recommendation
- Monitor process execution of 'launchctl' targeting known vendor labels and vendor-specific utility command lines.
- Validate whether observed commands are associated with authorized maintenance, package installations, or management agent activity.
- If unauthorized tampering is confirmed, isolate the host, verify the status of the affected security sensor via the vendor console, and investigate the source of the administrative privileges used.
