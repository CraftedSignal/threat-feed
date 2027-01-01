---
brief_id: brief-2026-12-31-rpg-stealer
event_id: brief-2026-12-31-rpg-stealer
revision: 1
activity_at: "2026-12-31T23:13:15Z"
title: RPG Stealer macOS Information Stealer
slug: 2026-12-rpg-stealer
description: Researchers have identified a new macOS information stealer named RPG Stealer that masquerades as a Google Chrome updater to harvest credentials and provide remote access.
date: "2026-12-31T23:13:15Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: D
  credibility: "3"
  rating: D3
  likelihood: roughly even chance
affected_os:
  - macOS
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1204
    technique_name: User Execution
    evidence: The starting point of the attack chain is a ClickFix lure that users are tricked into running on their Mac Terminal app
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1543
    technique_name: Create or Modify System Process
    subtechnique_id: T1543.001
    subtechnique_name: Launch Agent
    evidence: The loader then installs a LaunchAgent with the name "com.apple.systemservices.launcher"
references:
  - https://thehackernews.com/2026/12/new-macos-rpg-stealer-poses-as-chrome.html
iocs:
  - type: ip
    value: 196.251.107.17
ioc_counts:
  ip: 1
action_plan:
  hunt_leads:
    - lead: Search terminal command history or endpoint process logs for 'curl' commands originating from external IP addresses, specifically looking for attempts to download payloads from suspicious infrastructure that masquerade as update scripts.
      technique_id: T1204
      data_needed:
        - Process command line arguments
        - Endpoint shell history logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: The starting point of the attack chain is a ClickFix lure that users are tricked into running on their Mac Terminal app, in this case, a curl command that retrieves the loader from 196.251.107[.]17:8443.
    - lead: Monitor for the creation of new LaunchAgent files in user library directories where the filename matches 'com.apple.systemservices.launcher' or exhibits suspicious naming conventions mimicking Apple system services.
      technique_id: T1543
      data_needed:
        - File creation events
        - LaunchAgent configuration files
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The loader then installs a LaunchAgent with the name 'com.apple.systemservices.launcher,' which runs the watchdog component that, in turn, restarts the agent process.
---

## Overview
Jamf Threat Labs has disclosed a new macOS information stealer named RPG Stealer, which masquerades as a Google Chrome updater. The malware is delivered in a two-stage process: a loader signed with a legitimate Apple Developer ID ("DRASA STUDIO LTD (HFB2HC2T4J)") and an Objective-C agent.

## Attack Chain
The attack begins with a ClickFix-style lure that tricks users into executing a curl command in the macOS Terminal, retrieving a loader from the remote server 196.251.107[.]17. The loader contains an encrypted payload, which it decrypts to install two components: an agent (Chrome.Updater.app) and a watchdog (System Services.app). Persistence is established via a LaunchAgent named "com.apple.systemservices.launcher". The agent leverages social engineering to request Full Disk Access from the user.

## Impact
RPG Stealer exfiltrates browser passwords, cookies, cryptocurrency wallet data, messaging app data, developer secrets (SSH, AWS, cloud configurations), and Keychain contents. The agent provides remote access functionality, including an interactive shell, file transfer capabilities, a SOCKS5 proxy, keylogging, and Hidden Virtual Network Computing (HVNC).

## Recommendation
Apple has revoked the developer ID associated with the malware loader. Users should avoid executing unauthorized Terminal commands and remain cautious of prompts requesting Full Disk Access, especially those masquerading as browser updates.
