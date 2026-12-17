---
brief_id: brief-2026-12-16-linux-fim-persistence
event_id: brief-2026-12-16-linux-fim-persistence
revision: 1
activity_at: "2026-12-16T11:42:27Z"
title: Potential Persistence via File Modification
slug: 2026-12-linux-fim-persistence
description: This rule uses Elastic File Integrity Monitoring (FIM) to detect modifications to sensitive Linux files commonly used for persistence, privilege escalation, and defense evasion.
date: "2026-12-16T11:42:27Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
tags:
  - 'Domain: Endpoint'
  - 'OS: Linux'
  - 'Use Case: Threat Detection'
  - 'Tactic: Persistence'
  - 'Tactic: Credential Access'
  - 'Tactic: Privilege Escalation'
  - 'Tactic: Defense Evasion'
  - 'Data Source: File Integrity Monitoring'
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1053
    technique_name: Scheduled Task/Job
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1543
    technique_name: Create or Modify System Process
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1547
    technique_name: Boot or Logon Autostart Execution
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/integrations/fim/persistence_suspicious_file_modifications.toml
  - https://www.elastic.co/security-labs/primer-on-persistence-mechanisms
  - https://docs.elastic.co/integrations/fim
rules:
  - title: Potential Persistence via File Modification
    description: This rule leverages the FIM integration to detect file modifications of files that are commonly used for persistence on Linux systems, such as cron jobs, systemd services, SSH configurations, shell configurations, and AppArmor policies.
    platform: sigma
    severity: low
    tactics:
      - credential_access
      - defense_evasion
      - persistence
      - privilege_escalation
    data_sources:
      - file_event
      - linux
rules_count: 1
---

## Overview
This rule leverages the File Integrity Monitoring (FIM) integration to detect modifications to sensitive configuration files on Linux systems. These files are commonly used for cron jobs, systemd services, shell configurations, SSH, PAM, and other mechanisms that adversaries can abuse for persistence or privilege escalation.

## Attack Chain
- Persistence: Modification of cron, systemd services, shell configs, SSH keys, or autostart entries.
- Privilege Escalation: Alteration of sudoers or passwd/shadow files.
- Defense Evasion: Modifications to AppArmor policies or kernel module configurations.

## Impact
Unauthorized modifications to these system files can lead to persistence, privilege escalation, or the disabling of security enforcement mechanisms.

## Recommendation
To utilize this detection, the Elastic Agent must be installed and the FIM integration must be configured to monitor the specific paths defined in the rule's query. Organizations should baseline normal system update activity to reduce false positives associated with routine package management.
