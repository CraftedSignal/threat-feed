---
brief_id: brief-2026-12-07-linux-pam-mod
event_id: brief-2026-12-07-linux-pam-mod
revision: 1
activity_at: "2026-12-07T21:35:12Z"
title: 'Linux: Unauthorized modification of Pluggable Authentication Modules'
slug: 2026-12-linux-pam-mod
description: This detection monitors for unauthorized creation or modification of Pluggable Authentication Module (PAM) shared object files and configuration files, a technique used by adversaries for persistence and credential access.
date: "2026-12-07T21:35:12Z"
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
  - persistence
  - credential-access
  - linux
  - pam
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1556
    technique_name: Modify Authentication Process
    subtechnique_id: T1556.003
    subtechnique_name: Pluggable Authentication Modules
    evidence: Adversaries may exploit PAM by creating or altering its modules or configurations to gain persistence or capture credentials.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1556
    technique_name: Modify Authentication Process
    subtechnique_id: T1556.003
    subtechnique_name: Pluggable Authentication Modules
    evidence: Adversaries may exploit PAM by creating or altering its modules or configurations to gain persistence or capture credentials.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_pluggable_authentication_module_creation.toml
  - https://github.com/zephrax/linux-pam-backdoor
  - https://github.com/eurialo/pambd
  - http://0x90909090.blogspot.com/2016/06/creating-backdoor-in-pam-in-5-line-of.html
  - https://www.trendmicro.com/en_us/research/19/i/skidmap-linux-malware-uses-rootkit-capabilities-to-hide-cryptocurrency-mining-payload.html
rules:
  - title: Detect Unauthorized PAM Module or Configuration Modification
    description: Detects the creation or renaming of files in Linux PAM directories, potentially indicating unauthorized persistence or credential access attempts.
    platform: sigma
    severity: medium
    tactics:
      - persistence
    techniques:
      - T1556.003
    data_sources:
      - file_event
      - linux
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the PAM modification detection rule to Linux endpoints
      owner: Detection Engineering
      due: 48h
      evidence: Detection rule provided in source
  hunt_leads:
    - lead: Identify unauthorized modifications to files in /etc/pam.d/ or /lib/security/ not associated with package management processes.
      technique_id: T1556.003
      data_needed:
        - File creation/modification events in /etc/pam.d/*
        - File creation/modification events in /lib/security/*
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: Adversaries may exploit PAM by creating or altering its modules or configurations to gain persistence or capture credentials.
---

## Overview

Adversaries targeting Linux systems may manipulate Pluggable Authentication Modules (PAM) to achieve persistence or intercept credentials. This activity involves the creation or modification of shared object files (.so) within system security directories (e.g., /lib/security/, /etc/pam.d/) or the alteration of configuration files such as /etc/pam.conf. This detection logic flags suspicious file creation and renaming operations within these sensitive paths while excluding known legitimate processes, such as package managers and system update utilities.

## Recommendation

- Deploy the provided detection logic to monitor file operations in critical PAM directories.
- Investigate any alerts by verifying the parent process, user context, and command-line arguments to distinguish between legitimate system maintenance and unauthorized modifications.
- If unauthorized changes are detected, restore affected PAM configurations from known good backups, rotate potentially compromised credentials, and conduct a thorough system scan for malicious payloads.
- Maintain an updated allowlist of authorized system management processes to reduce false positives in the detection logic.
