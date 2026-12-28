---
brief_id: brief-2026-12-28-rmm-abuse
event_id: brief-2026-12-28-rmm-abuse
revision: 1
activity_at: "2026-12-28T16:23:32Z"
title: 'RMM Abuse: Detecting Malicious Use of Legitimate Remote Management Tools'
slug: 2026-12-rmm-abuse
description: Attackers are leveraging legitimate RMM tools like ScreenConnect and AnyDesk to establish persistent, remote-access channels by masquerading as standard administrative activity.
date: "2026-12-28T16:23:32Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/
  observed_at: "2026-12-28T16:23:32Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
products:
  - AnyDesk
  - ScreenConnect
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1219
    technique_name: Remote Access Software
    evidence: Attackers increasingly rely on a living-off-the-land (LotL) approach, leveraging legitimate, pre-existing or trusted administrative tools rather than custom malware... Attackers can use RMM tools as part of this strategy.
references:
  - https://unit42.paloaltonetworks.com/rmm-abuse-threat-hunting/
iocs:
  - type: domain
    value: updateblocker.org
ioc_counts:
  domain: 1
action_plan:
  hunt_leads:
    - lead: Identify installations or service creations of RMM software (ScreenConnect, AnyDesk) triggered by abnormal parent processes such as web server processes (e.g., w3wp.exe) or command-line utilities (e.g., curl.exe), or installations occurring in masqueraded file paths.
      technique_id: T1219
      data_needed:
        - Process creation logs
        - Service installation events
        - Command line arguments
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Monitor for RMM service installations that originate from unusual processes (e.g., IIS worker processes, LOLBins) or that utilize masqueraded paths/names.
---

## Overview
Unit 42 researchers identified that attackers exploit legitimate, signed RMM tools to facilitate malicious activities without needing custom malware for access. By employing techniques such as Authenticode stuffing to embed attacker configurations within signed binaries, and masquerading installations as standard system components (e.g., as Microsoft Visual C++), attackers bypass traditional signature-based security.

## Attack Chain
- CL-CRI-1313: Attackers used look-alike lure domains to distribute ZIP archives containing an executable that sideloads a malicious DLL, which subsequently performs a silent, masqueraded installation of a rogue ScreenConnect client. The RMM client is used to push PowerShell scripts that weaken host defenses, establish persistence via Run keys and scheduled tasks, and deploy the Digger RAT.
- CL-UNK-1332: In an espionage-focused intrusion against a government portal, attackers exploited an internet-facing IIS server to drop web shells. From these shells, they used curl.exe to download and silently install a rogue AnyDesk service, configuring it with a password for persistent remote access. This service was used as a fallback channel alongside the web shells.

## Impact
Successful RMM abuse grants attackers interactive, persistent remote control over infected hosts, enabling tasks such as credential theft, cryptomining, exfiltration, and lateral movement while blending in with routine administrative operations.

## Recommendation
- Implement the four-layer hunting model (Context, Delivery, Hiding, Impact) to distinguish legitimate RMM use from attacker misuse.
- Monitor for RMM service installations that originate from unusual processes (e.g., IIS worker processes, LOLBins) or that utilize masqueraded paths/names.
- Audit RMM client configurations for unauthorized relay addresses or non-corporate management infrastructure.
