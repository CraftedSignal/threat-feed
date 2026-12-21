---
brief_id: brief-2026-12-21-silver-fox-valleyrat
event_id: brief-2026-12-21-silver-fox-valleyrat
revision: 1
activity_at: "2026-12-21T22:03:22Z"
title: 'Silver Fox activity: Telegram phishing and ValleyRAT deployment'
slug: 2026-12-silver-fox-valleyrat
description: The Chinese-linked threat actor Silver Fox is distributing the ValleyRAT backdoor via Telegram phishing campaigns using malicious LNK files and multi-stage PowerShell loaders.
date: "2026-12-21T22:03:22Z"
type: advisory
types:
  - advisory
severities:
  - medium
actors:
  - Silver Fox
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: Content verified against provided news article.
tags:
  - malware
  - phishing
  - espionage
  - windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    subtechnique_id: T1566.001
    subtechnique_name: Spearphishing Attachment
    evidence: The latest attack is something of a departure from these approaches in that it begins with a phishing message on Telegram, which contains a ZIP archive with a malicious Windows shortcut (LNK) file.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.003
    subtechnique_name: Windows Command Shell
    evidence: Once launched, the LNK file runs an obfuscated PowerShell command to trigger a multi-stage sequence that ends with the deployment of ValleyRAT.
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1574
    technique_name: Hijack Execution Flow
    subtechnique_id: T1574.002
    subtechnique_name: DLL Side-Loading
    evidence: chgport.exe, a legitimate component of Tonghuashun software that's used to sideload "LoggerCollector.dll"
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1547
    technique_name: Boot or Logon Autostart Execution
    subtechnique_id: T1547.001
    subtechnique_name: Registry Run Keys / Startup Folder
    evidence: gmodule-2.0.dll, which sets up persistence for "LoggerCollector.dll" by modifying the Registry's autorun keys to add "chgport.exe"
    confidence_band: high
references:
  - https://thehackernews.com/2026/12/suspected-silver-fox-hackers-target.html
iocs:
  - type: ip
    value: 82.23.246.75
  - type: ip
    value: 137.220.155.23
ioc_counts:
  ip: 2
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Block C2 IP addresses 82.23.246.75 and 137.220.155.23.
      owner: SOC
      due: 24h
      evidence: Source identified these as C2 servers.
  hunt_leads:
    - lead: Identify LNK file creation or execution originating from messaging application directories (e.g., Telegram Desktop).
      technique_id: T1566.001
      data_needed:
        - Process creation events (Event ID 1)
        - File creation events (Event ID 11)
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The phishing campaign delivers a ZIP archive via Telegram containing a malicious LNK file.
    - lead: Monitor for DLL side-loading using chgport.exe or vmtoolsd.exe in non-standard paths.
      technique_id: T1574.002
      data_needed:
        - Image load events
        - Process execution metadata
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The malware sideloads LoggerCollector.dll using chgport.exe and gmodule-2.0.dll using vmtoolsd.exe.
---

## Overview

Kaspersky observed the Chinese-attributed threat actor Silver Fox using Telegram phishing to target users in Belarus with the ValleyRAT (aka Winos 4.0) remote access trojan. The campaign delivers ZIP archives containing malicious LNK files. Silver Fox has previously targeted Asian countries and Russia, and this activity suggests an expansion of their operations. While the group historically used tax-themed phishing or malicious installers for popular software, this Telegram-based approach signifies a tactical shift.

## Attack Chain

1. Initial Access: Phishing message delivered via Telegram containing a ZIP archive with a malicious Windows shortcut (LNK) file.
2. Execution: The LNK file executes an obfuscated PowerShell script.
3. Staging: The script downloads a secondary ZIP archive ("Yonhu-55.zip") from 82.23.246.75.
4. DLL Side-Loading (Tonghuashun): The payload executes "chgport.exe" to load the rogue DLL "LoggerCollector.dll".
5. Shellcode Loading: "LoggerCollector.dll" loads and executes encrypted shellcode from "BBC.bin" or "PW.bin".
6. Payload Deployment: The shellcode downloads the primary ValleyRAT component ("myABC.dll") from 137.220.155.23.
7. Persistence: The malware uses "vmtoolsd.exe" to side-load "gmodule-2.0.dll", which modifies the Windows Registry to ensure "chgport.exe" executes on boot.

## Impact

ValleyRAT provides broad information-gathering capabilities, including taking screenshots, executing commands, retrieving additional modules, and exfiltrating data from browsers, Telegram, and QQ.

## Recommendation

- Monitor for suspicious LNK file execution and subsequent PowerShell activity originating from messaging applications like Telegram.
- Implement endpoint detection for DLL side-loading patterns involving legitimate binaries such as "chgport.exe" and "vmtoolsd.exe".
- Block network communication to the identified C2 infrastructure at the perimeter.
- Inspect system Registry for unauthorized autorun modifications.
