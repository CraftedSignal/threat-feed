---
brief_id: brief-2026-12-31-crackmapexec-execution
event_id: brief-2026-12-31-crackmapexec-execution
revision: 1
activity_at: "2026-12-31T12:41:00Z"
title: 'HackTool: CrackMapExec execution'
slug: 2026-12-crackmapexec-execution
description: This brief provides detection logic to identify the execution of CrackMapExec based on characteristic command-line flag combinations used by the tool.
date: "2026-12-31T12:41:00Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "3"
  rating: B3
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Detection logic sourced from official SigmaHQ repository.
tags:
  - hacktool
  - credential-access
  - lateral-movement
  - windows
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/windows/process_creation/proc_creation_win_hktl_crackmapexec_execution.yml
rules:
  - title: HackTool - CrackMapExec Execution
    description: Detects the use of CrackMapExec via common command-line flag combinations and module usage patterns.
    platform: sigma
    severity: high
    tactics:
      - execution
    techniques:
      - T1059.001
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - Detection Engineering
  immediate_actions:
    - action: Deploy Sigma rule 42a993dd-bb3e-48c8-b372-4d6684c4106c to SIEM
      owner: Detection Engineering
      due: 48h
  hunt_leads:
    - lead: Identify rare process execution involving common post-exploitation flag patterns (e.g., -u, -p, --local-auth) in command line
      data_needed:
        - Process creation events with full command line arguments
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: Source rule references specific flag combinations indicative of malicious tool use.
---

## Overview

CrackMapExec is a post-exploitation tool often used to automate assessments of Active Directory networks. It leverages various protocols including SMB, MSSQL, and WMI to perform credential harvesting, lateral movement, and command execution. This brief provides Sigma detection rules to identify its execution by matching specific command-line argument patterns, which remain effective even if the binary is renamed.

## Recommendation

Deploy the provided Sigma rule to your SIEM to monitor process creation events for command-line arguments indicative of CrackMapExec activity. Focus on alerts identifying authentication attempts with common flags like --local-auth or modules such as pe_inject.
