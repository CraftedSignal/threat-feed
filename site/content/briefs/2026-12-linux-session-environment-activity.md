---
brief_id: brief-2026-12-16-linux-session-environment-activity
event_id: brief-2026-12-16-linux-session-environment-activity
revision: 1
activity_at: "2026-12-16T18:22:00Z"
title: Linux Session Environment Configuration File Activity
slug: 2026-12-linux-session-environment-activity
description: This detection rule identifies file creation and change activity involving system-wide and per-user Linux session environment configuration files that adversaries may abuse for persistence.
date: "2026-12-16T18:22:00Z"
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
  - persistence
  - linux
  - endpoint
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1546
    technique_name: Event Triggered Execution
    evidence: Adversaries may abuse this configuration to alter executable search paths, interpreter behavior, or startup processing for persistence.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/persistence_linux_session_environment_configuration_file_activity.toml
  - https://www.freedesktop.org/software/systemd/man/latest/environment.d.html
  - https://man7.org/linux/man-pages/man8/pam_env.8.html
  - https://man7.org/linux/man-pages/man5/pam_env.conf.5.html
  - https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html
action_plan:
  hunt_leads:
    - lead: Identify unauthorized modifications or creations of files within known session configuration directories (e.g., /etc/environment, /etc/environment.d/, ~/.config/environment.d/) by non-system processes. Filter out known-good package management paths and focus on processes that are not associated with authorized configuration management tools or OS updates.
      technique_id: T1546
      data_needed:
        - file.path
        - file.name
        - event.type
        - process.executable
        - process.args
        - user.name
        - host.os.type
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Adversaries may abuse this configuration to alter executable search paths, interpreter behavior, or startup processing for persistence.
---

## Overview
This rule detects file creation and change activity involving Linux system-wide and per-user session environment configuration files, including those in `/etc/environment`, `/etc/environment.d/`, `/etc/security/pam_env.conf`, `/run/environment.d/`, `/usr/lib/environment.d/`, `/usr/local/lib/environment.d/`, `/home/*/.config/environment.d/`, `/home/*/.pam_environment`, `/root/.config/environment.d/`, and `/root/.pam_environment`. These files can define variables inherited by future PAM, systemd user-manager, shell, and desktop sessions.

## Attack Chain
Adversaries may abuse this configuration to alter executable search paths, interpreter behavior, or startup processing for persistence.

## Impact
Modifications to these files can influence the environment variables inherited by future sessions, affecting the behavior of shells, graphical sessions, and user services.

## Recommendation
- Review the affected path, operation, responsible process, parent process, user, timestamp, and process command line.
- Determine which component reads the file on the affected host, such as `pam_env`, a systemd environment generator, a display manager, or another session wrapper.
- Retrieve the file and inspect new or changed variable names, values, path precedence, referenced files, interpreter options, and executable search locations.
- Review whether the change is system-wide or limited to one user, and identify sessions and user services started after the modification.
- Correlate the activity with subsequent non-interactive shells, graphical logins, user-manager starts, unusual child processes, execution from writable directories, and outbound network connections.
- Establish provenance through package ownership, configuration-management records, user activity, and comparison with equivalent systems.
- Remove unauthorized assignments, restore trusted configuration, and verify ownership and permissions. Terminate malicious processes and invalidate affected sessions where necessary.
