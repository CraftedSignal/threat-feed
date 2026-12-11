---
brief_id: brief-2026-12-07-linux-account-discovery
event_id: brief-2026-12-07-linux-account-discovery
revision: 1
activity_at: "2026-12-07T03:04:06Z"
title: Linux local system account discovery techniques
slug: 2026-12-linux-account-discovery
description: This brief provides a detection strategy for identifying the enumeration of local Linux user accounts and sensitive configuration files through common command-line utilities.
date: "2026-12-07T03:04:06Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Detection logic reflects standard Linux process creation auditing
tags:
  - discovery
  - linux
  - threat-detection
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1087.001
    technique_name: Local Account
    evidence: Adversaries may read files such as /etc/passwd, /etc/shadow, and /etc/sudoers, or use tools like getent, id, who, and finger to identify accounts and privilege levels on a compromised system.
    confidence_band: high
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/linux/process_creation/proc_creation_lnx_local_account.yml
rules:
  - title: Local System Accounts Discovery Attempt - Linux
    description: Detects attempts to enumerate local user accounts via common Linux utilities and sensitive file access.
    platform: sigma
    severity: low
    tactics:
      - discovery
    techniques:
      - T1087.001
    data_sources:
      - process_creation
      - linux
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy Sigma rule to capture account discovery telemetry
      owner: Detection Engineering
      due: 48h
  hunt_leads:
    - lead: Identify irregular use of account enumeration tools by non-admin service accounts
      technique_id: T1087.001
      data_needed:
        - Process creation events including parent process and user context
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: Adversaries may use tools like getent, id, who, and finger to identify accounts and privilege levels on a compromised system.
---

## Overview

Adversaries often attempt to enumerate local user accounts and examine sensitive system configuration files to map the environment and identify privilege escalation paths. This activity involves reading files like /etc/passwd, /etc/shadow, and /etc/sudoers, or executing system utilities such as getent, id, who, and finger. This brief provides a detection approach for monitoring these processes on Linux systems.

## Recommendation

- Deploy the provided Sigma rule to your SIEM to monitor for unauthorized account discovery attempts.
- Baseline administrative activity in your environment to distinguish legitimate system management from potentially malicious enumeration.
- Prioritize alerts originating from non-administrative service accounts or web servers.
