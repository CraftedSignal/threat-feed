---
brief_id: brief-2026-12-15-macos-screensaver-persistence
event_id: brief-2026-12-15-macos-screensaver-persistence
revision: 1
activity_at: "2026-12-15T17:36:28Z"
title: 'macOS: Persistence via malicious screensaver engine execution'
slug: 2026-12-macos-screensaver-persistence
description: The macOS ScreenSaverEngine process can be abused to maintain persistence by spawning child processes through malicious .saver bundles.
date: "2026-12-15T17:36:28Z"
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
tags:
  - macos
  - persistence
  - endpoint
affected_os:
  - macos
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1546
    technique_name: Event Triggered Execution
    subtechnique_id: T1546.002
    subtechnique_name: Screensaver
    evidence: An adversary can maintain persistence on a macOS endpoint by creating a malicious screensaver (.saver) file and configuring the screensaver plist file to execute code each time the screensaver is activated.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/persistence_screensaver_engine_unexpected_child_process.toml
  - https://posts.specterops.io/saving-your-access-d562bf5bf90b
  - https://github.com/D00MFist/PersistentJXA
rules:
  - title: Unexpected Child Process of macOS Screensaver Engine
    description: Identifies when a child process is spawned by the screensaver engine process, which is consistent with an attacker's malicious payload being executed after the screensaver activated.
    platform: sigma
    severity: medium
    tactics:
      - persistence
    techniques:
      - T1546.002
    data_sources:
      - process_creation
      - macos
rules_count: 1
---

## Overview
Adversaries can maintain persistence on macOS endpoints by creating a malicious .saver bundle and configuring the screensaver plist file to execute code when the screensaver activates. The ScreenSaverEngine process manages the active screensaver, and spawning a child process from this engine is uncommon in normal operations.

## Attack Chain
An adversary creates a malicious .saver bundle and modifies the corresponding screensaver plist file to execute code. When the user's screensaver activates, the ScreenSaverEngine initiates the malicious process.

## Impact
Successful exploitation allows an adversary to maintain persistence, executing arbitrary code with the privileges of the user every time the screensaver activates.

## Recommendation
- Review child process details, including executable, command line, and code signature, to determine if they are legitimate components of an installed screensaver.
- Identify the active screensaver by reviewing 'com.apple.screensaver.*.plist' files in the user's library or 'Index.plist' in Application Support on macOS 14 and later.
- Inspect .saver bundles in '~/Library/Screen Savers/' or '/Library/Screen Savers/' for code signature, origin, and contents.
- Reset the screensaver to an Apple-provided default and remove malicious .saver bundles if confirmed as malicious.
- Create exceptions for specific signed child executables rather than all ScreenSaverEngine children if legitimate third-party screensavers trigger alerts.
