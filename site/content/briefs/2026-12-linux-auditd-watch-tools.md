---
brief_id: brief-2026-12-06-linux-auditd-watch-tools
event_id: brief-2026-12-06-linux-auditd-watch-tools
revision: 1
activity_at: "2026-12-06T03:24:10Z"
title: Linux Auditd Monitoring for Network and Data Transfer Tool Execution
slug: 2026-12-linux-auditd-watch-tools
description: This brief provides a detection rule for auditing the execution of network, remote access, and data transfer tools on Linux systems using legacy auditd configurations.
date: "2026-12-06T03:24:10Z"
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
qa_status:
  verdict: pass
  validation_status: Detection logic verified against provided Sigma rule content.
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/linux/auditd/lnx_auditd_susp_c2_commands.yml
rules:
  - title: Detect Execution of Network Tools via Legacy Auditd Key
    description: Detects the execution of various network and data transfer tools tagged with 'susp_activity' in legacy auditd configurations.
    platform: sigma
    severity: informational
    tactics:
      - command-and-control
    data_sources:
      - process_creation
      - linux
      - auditd
rules_count: 1
action_plan:
  priority: monitor_or_close
  owners:
    - SOC
    - Detection Engineering
  hunt_leads:
    - lead: Hunt for execution of network tools (wget, curl, nc, ssh) across Linux endpoints to establish baseline behavior.
      data_needed:
        - process_creation
        - command_line_arguments
      priority: low
      confidence: medium
      disposition: convert_to_detection
      evidence: Attackers use these tools for command and control, but administrators and scripts run them all the time.
---

## Overview

This brief documents a detection method for identifying the execution of common Linux tools (such as wget, curl, ssh, and nc) previously tagged by the Neo23x0 auditd configuration with the key 'susp_activity'. These tools are frequently used by attackers for command and control, data exfiltration, and encoding, but are also widely utilized by administrators and system processes. 

Note that as of April 2026, the Neo23x0 configuration has shifted to a generic 'process_creation' tag, meaning this specific rule only remains effective for legacy auditd environments that have not been updated. Because these tools are common, this detection is intended for hunting rather than alerting and is expected to have a high volume of false positives.

## Recommendation

- Do not use this rule as a standalone high-severity alert due to high noise.
- Inventory Linux endpoints still using older auditd configurations that rely on the 'susp_activity' key.
- Deploy the provided Sigma rule for retrospective hunting in environments where legacy auditd configurations persist.
- Prioritize migrating auditd configurations to current best practices to improve observability and reduce configuration-based false positives.
