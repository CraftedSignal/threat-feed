---
brief_id: brief-2026-12-16-linux-history-deletion
event_id: brief-2026-12-16-linux-history-deletion
revision: 1
activity_at: "2026-12-16T18:21:45Z"
title: 'Linux: Command History File Deletion Detection'
slug: 2026-12-linux-history-deletion
description: This detection identifies the deletion of shell and database command history files on Linux systems, a technique used by adversaries to remove evidence of malicious activity.
date: "2026-12-16T18:21:45Z"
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
  validation_status: Detection rule logic based on standard Linux history files.
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1070
    technique_name: Indicator Removal
    subtechnique_id: T1070.003
    subtechnique_name: Clear Command History
    evidence: Adversaries may delete these files to remove evidence of commands executed during an intrusion and hinder forensic investigation.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_linux_command_history_file_deletion.toml
  - https://attack.mitre.org/techniques/T1070/003/
rules:
  - title: Detect Linux Command History File Deletion
    description: Detects the deletion of common shell and database command history files, which may indicate an attempt to remove evidence of attacker activity.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
    techniques:
      - T1070.003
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
    - action: Enable and validate File Integrity Monitoring (FIM) or EDR file event logging for critical Linux servers.
      owner: IT Operations
      due: 48h
      evidence: Requires Linux file event data from EDR or Auditbeat.
  hunt_leads:
    - lead: Investigate unusual deletions of history files by service accounts, especially those located in non-standard directories like /var/lib.
      technique_id: T1070.003
      data_needed:
        - File deletion events
        - Process command line metadata
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: Service accounts may use home directories below locations such as /var/lib.
---

## Overview

Adversaries may delete shell, database client, and interactive command history files after gaining interactive access to a Linux system. Removing these files is a common defense evasion technique intended to destroy evidence of command execution, hindering forensic investigation and incident response. This rule monitors for the deletion of common history files, including .bash_history, .mysql_history, .psql_history, and others, regardless of the tool used to perform the deletion.

## Impact

Successful deletion of history files removes audit trails for commands executed during an intrusion, including database discovery, credential access, and data collection activities, significantly complicating post-incident analysis.

## Recommendation

- Deploy the provided detection logic to monitor for unauthorized deletion of command history files.
- Investigate deletions associated with unexpected accounts, service accounts, or processes not linked to known maintenance operations.
- Correlate deletion events with preceding login, process, and network activity to determine the scope of the intrusion.
- Validate that file integrity monitoring or EDR solutions are configured to audit the specific history file paths in use across your Linux fleet.
