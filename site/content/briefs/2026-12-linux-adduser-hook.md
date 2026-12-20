---
brief_id: brief-2026-12-16-linux-adduser-hook
event_id: brief-2026-12-16-linux-adduser-hook
revision: 1
activity_at: "2026-12-16T18:21:50Z"
title: Linux Adduser Lifecycle Hook File Activity
slug: 2026-12-linux-adduser-hook
description: The Elastic detection rule monitors for the creation or modification of Debian adduser and deluser local lifecycle hooks, which can be leveraged to execute commands with root privileges.
date: "2026-12-16T18:21:50Z"
type: advisory
types:
  - advisory
severities:
  - low
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
tags:
  - Persistence
  - Linux
  - Endpoint
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1546
    technique_name: Event Triggered Execution
    evidence: Adversaries may create or replace these files to establish persistent or privileged execution during subsequent account-management activity.
references:
  - https://manpages.debian.org/bookworm/adduser/adduser.local.8.en.html
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_linux_adduser_lifecycle_hook_file_activity.toml
rules:
  - title: Linux Adduser Lifecycle Hook File Activity
    description: Detects file creation and change activity involving Debian adduser and deluser local lifecycle hooks.
    platform: sigma
    severity: low
    data_sources:
      - file_event
      - linux
rules_count: 1
---

## Overview
Debian's `adduser` and `deluser` utilities can invoke `/usr/local/sbin/adduser.local` and `/usr/local/sbin/deluser.local` during account lifecycle operations. These optional hooks execute commands with the privileges of the invoking account, typically root. Adversaries may create or modify these files to establish persistence or gain privileged execution during subsequent account-management activity.

## Attack Chain
- Persistence: Adversaries create or modify hook files in `/usr/local/sbin/` to execute arbitrary commands when account management tasks are performed.

## Impact
Unauthorized hook files allow for command execution with elevated privileges during account creation or removal processes.

## Recommendation
Monitor file creation and change events for `/usr/local/sbin/adduser.local` and `/usr/local/sbin/deluser.local`. Investigate the provenance and content of these files to ensure they align with legitimate provisioning or configuration-management workflows. Inspect scripts for unauthorized shell commands and correlate activity with `adduser`, `deluser`, `useradd`, or `userdel` execution.
