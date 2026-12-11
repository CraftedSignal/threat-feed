---
brief_id: brief-2026-12-07-linux-screen-capture
event_id: brief-2026-12-07-linux-screen-capture
revision: 1
activity_at: "2026-12-07T21:34:49Z"
title: Linux Video Recording or Screenshot Activity Detected
slug: 2026-12-linux-screen-capture
description: This detection monitors for the execution of common Linux screenshot and video recording utilities by atypical parent processes.
date: "2026-12-07T21:34:49Z"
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
  likelihood: likely
tags:
  - collection
  - linux
  - threat-detection
affected_os:
  - Linux
mitre_ttps:
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1113
    technique_name: Screen Capture
    evidence: Adversaries may collect video or screenshot data from users or systems for a variety of reasons including espionage, credential theft, or reconnaissance.
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1125
    technique_name: Video Capture
    evidence: Adversaries may collect video or screenshot data from users or systems for a variety of reasons including espionage, credential theft, or reconnaissance.
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/linux/collection_potential_video_recording_or_screenshot_activity.toml
rules:
  - title: Linux Video Recording or Screenshot Activity Detected
    description: Detects the execution of common Linux screenshot and recording utilities when triggered by potentially atypical parent processes.
    platform: sigma
    severity: low
    tactics:
      - collection
    techniques:
      - T1113
      - T1125
    data_sources:
      - process_creation
      - linux
rules_count: 1
---

## Overview

This rule identifies the launch of common Linux screenshot or screen-recording tools - such as scrot, gnome-screenshot, flameshot, grim, or obs - when triggered by an atypical parent process. Adversaries may use these utilities for reconnaissance, credential theft, or the collection of sensitive visual data.

## Attack Chain

Attackers may use compromised user sessions or remote shells to spawn screenshot utilities during credential entry to capture MFA codes or application windows, or initiate screen recording to persistently capture desktop activity.

## Impact

Unauthorized capture of visual data can lead to espionage, credential theft, and the exposure of sensitive information displayed on the user's desktop or within application windows.

## Recommendation

- Investigate process lineage to determine if the capture was launched interactively or via non-standard means (e.g., SSH, cron, or systemd).
- Inspect environment variables (DISPLAY, WAYLAND_DISPLAY, XAUTHORITY) and command-line arguments for anomalous capture targets.
- Monitor for the creation of new media files (.png, .jpg, .webm, .mkv) in temporary or user-writable directories.
- Harden environments by uninstalling unneeded utilities and enforcing access control policies like AppArmor or SELinux.
