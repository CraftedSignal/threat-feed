---
brief_id: brief-2026-12-16-linux-graphical-hook-activity
event_id: brief-2026-12-16-linux-graphical-hook-activity
revision: 1
activity_at: "2026-12-16T18:21:56Z"
title: Linux Graphical Session Hook File Activity
slug: 2026-12-linux-graphical-hook-activity
description: This detection rule identifies file creation and rename activity involving Linux graphical session initialization hooks which may be used by adversaries for persistence.
date: "2026-12-16T18:21:56Z"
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
  likelihood: likely
tags:
  - Persistence
  - Linux
  - X11
  - Display Manager
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1037
    technique_name: Boot or Logon Initialization Scripts
    evidence: Adversaries may modify them to establish persistence or event-triggered execution.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_linux_graphical_session_hook_file_activity.toml
  - https://manpages.debian.org/bookworm/x11-common/Xsession.5.en.html
  - https://docs.oracle.com/cd/E88353_01/html/E72487/gdm-8.html
  - https://github.com/canonical/lightdm/blob/main/data/lightdm.conf
  - https://manpages.debian.org/stable/sddm/sddm.conf.5.en.html
action_plan:
  hunt_leads:
    - lead: Identify non-standard file modifications or creations within graphical session directories (X11, GDM, LightDM, SDDM, or user-specific .xsession/.xprofile files) that are not attributed to known package managers or configuration management utilities.
      technique_id: T1037
      data_needed:
        - file.path
        - event.type
        - process.executable
        - user.name
        - process.parent.name
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Adversaries may modify them to establish persistence or event-triggered execution.
---

## Overview
Linux graphical logins are assembled by various session wrappers, display managers, and desktop components. Adversaries may modify initialization scripts or configuration files to achieve persistence or event-triggered execution with the privileges of the root user or the authenticating user.

## Attack Chain
Adversaries may modify X11 session scripts, display manager hooks (GDM, LightDM, SDDM), or user-specific initialization files (e.g., .xprofile, .xsession) to execute arbitrary commands upon graphical display initialization or session startup.

## Impact
Successful modification of these hooks can lead to persistent execution of malicious commands during graphical login, operating with the privileges of either the root user or the user account authenticating to the system.

## Recommendation
Monitor file creation and rename events in critical Linux graphical initialization paths. Investigate unauthorized modifications by reviewing the responsible process, parent process, and file contents. Exclude legitimate administrative activity such as package manager updates (e.g., apt, yum, rpm) and configuration management tool execution (e.g., Puppet, Ansible, Chef).
