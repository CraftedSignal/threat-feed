---
brief_id: brief-2026-12-11-linux-masquerading-script
event_id: brief-2026-12-11-linux-masquerading-script
revision: 1
activity_at: "2026-12-11T18:37:33Z"
title: Shell Script with a Masquerading File Extension
slug: 2026-12-linux-masquerading-script
description: This detection rule identifies when a Linux shell directly executes a script file disguised with a common image, media, or document extension to evade visual inspection and security controls.
date: "2026-12-11T18:37:33Z"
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
  likelihood: roughly even chance
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1036
    technique_name: Masquerading
    subtechnique_id: T1036.008
    subtechnique_name: Masquerade File Type
    evidence: Adversaries may disguise scripts as benign files to evade visual inspection and security controls.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/defense_evasion_shell_script_with_masquerading_file_extension.toml
action_plan:
  hunt_leads:
    - lead: Identify shell process execution where the argument count is exactly 2 and the file path ends in common non-executable extensions (e.g., .pdf, .docx, .jpg). Group results by process name and argument to identify suspicious scripts disguised as benign document or media files.
      technique_id: T1036
      data_needed:
        - process.name
        - process.args
        - process.args_count
        - event.action
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: Adversaries may disguise scripts as benign files to evade visual inspection and security controls.
---

## Overview
Adversaries may disguise shell scripts as benign files by using common image, media, or document extensions to evade visual inspection and security controls. This rule detects when a Linux shell interpreter is used to directly execute a file with such a misleading extension.

## Attack Chain
- Defense Evasion: Adversaries rename malicious scripts to appear as benign files (e.g., .jpg, .pdf, .docx).
- Execution: A Linux shell process executes the file directly.

## Impact
Disguised files may be used to mislead users or analysts regarding the content of the script, potentially facilitating unauthorized execution or malicious activity.

## Recommendation
- Investigate `process.args`, `process.command_line`, and process ancestry to identify the disguised file and its origin.
- Examine the file content, hash, permissions, owner, and creation or download events.
- Determine whether the file was delivered via email, web download, or other means.
- Search for evidence of follow-on activities such as persistence, credential access, or network connections.
- Isolate the host and quarantine the file if execution is unauthorized.
