---
brief_id: brief-2027-01-02-agentic-offensive-framework-supply-chain-attack
event_id: brief-2027-01-02-agentic-offensive-framework-supply-chain-attack
revision: 1
activity_at: "2027-01-02T02:40:19Z"
title: DEUTZ SerDia Software Supply Chain Attack Utilizing Agentic Offensive Framework
slug: 2027-01-agentic-offensive-framework-supply-chain-attack
description: Threat actors compromised an official software update channel for DEUTZ SerDia engine-diagnostic software to deliver credential-stealing malware across hundreds of organizations using an agentic offensive framework.
date: "2027-01-02T02:40:19Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: almost certain
qa_status:
  verdict: pass
  validation_status: All fields verified against Microsoft Threat Intelligence blog post.
tags:
  - supply-chain
  - credential-stealer
  - agentic-ai
  - malware
  - vbs
  - powershell
vendors:
  - DEUTZ
products:
  - SerDia (Setup_DeutzUpdateTool_1.0.11.11)
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: Using the framework, threat actors breached the hosting service for the company’s update channel and pushed out a rapidly adaptive series of malicious updates
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1547
    technique_name: Boot or Logon Autostart Execution
    subtechnique_id: T1547.001
    subtechnique_name: Registry Run Keys / Startup Folder
    evidence: The updater placed scripts, zz9911.exe, and zz9911.lnk in the all-users Startup folder, C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.005
    subtechnique_name: Visual Basic
    evidence: At sign-in, Explorer launches the executable and opened the Visual Basic Script (VBScript) files with wscript.exe.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.001
    subtechnique_name: PowerShell
    evidence: The launcher starts the sibling zz9911.ps1 in hidden, noninteractive PowerShell with ExecutionPolicy Bypass.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1555
    technique_name: Credentials from Password Stores
    evidence: PowerShell and DLL helpers attempt browser-key recovery through Windows DPAPI.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071
    technique_name: Application Layer Protocol
    subtechnique_id: T1071.001
    subtechnique_name: Web Protocols
    evidence: The scripts POST both command output and file contents to hxxps://deutz-diagnose[.]de/zz9911b/c.php.
    confidence_band: high
references:
  - https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/
iocs:
  - type: hash_sha256
    value: b09ff6356f3c540ab735e25eeae925b02e5ca8acc0e63ac80ab709d6f886d3fb
  - type: hash_sha256
    value: 0e178997831f78d6765ca7b4605e5902e7ffd5a23acae315513f52595eaa1470
  - type: hash_sha256
    value: 07b5af87bb962b204ee92a750e8afce32b7763d22f9d69d2121130c5798c8505
  - type: hash_sha256
    value: 030e9c477dfd2f834e856023af6bd1d7f8485202d1d28fa17ca3ddc3151a9d51
  - type: hash_sha256
    value: b722a866140a2886bf7b4d6e4568d23d73c734146d2501fa38821b587bf5becd
  - type: hash_sha256
    value: 2ef8fead7ea21cd22005c4f952f633c6cc54eac2c972420c8cf89190fc675606
  - type: hash_sha256
    value: fe7ec093fbfe3d4e5524e90a65d5cb3fe1b0ea0b74a4b3366a116275ad33eedf
  - type: hash_sha256
    value: 7759df9d7d413610bbc214962fa700ebd6dc614b77920d5582da0890488de905
  - type: hash_sha256
    value: 9809cdc14163c2de4ed9135aa7846d4a8dcd163ffc8a7289c5e438176069722b
  - type: hash_sha256
    value: c0ce01e3a25603c92bfff3f4f55cd9900a44c8041e3e6679f90709624698d389
  - type: hash_sha256
    value: 9585ccea8cdd4782e9a54e549a7b484f5cf9f4e87bf65f9a9e66bf9834481d38
  - type: hash_sha256
    value: 65faa114fc52ef8ebd0c789f93747e867ec035355cadb6144bbe05c472876715
  - type: hash_sha256
    value: 228a45ba3d3deab12a808e55b7d2d0d09963e822c7ff8babcfc01c8b15dd9f47
  - type: hash_sha256
    value: ada106ec13d0225673257fee6691bf2a0250c154453ea42a31d823bdde07b42b
  - type: hash_sha256
    value: 682fc7554ee24aa375bf3acf358f47dfb81149c291b6c10cdd328153297353ea
  - type: hash_sha256
    value: 32bc2918b72ffed2c0f9e21680fbeecac3e309185d0a3e7aeed8b0020e7483b3
  - type: hash_sha256
    value: 847945ee0357ba428a66f3f6d39caa42ae1d326a657998335fd4488de341febf
  - type: hash_sha256
    value: 1710288e724fb86719aad4cb9ff17c844151e20bc5acc3c73ad24aa42e530478
ioc_counts:
  hash_sha256: 18
rules:
  - title: Rundll32 Execution of Campaign DLL Helpers
    description: Detects rundll32.exe executing campaign-associated DLLs (zzd32.dll or zzd64.dll) as observed in the SerDia supply chain attack.
    platform: sigma
    severity: high
    tactics:
      - execution
    techniques:
      - T1218.011
    data_sources:
      - process_creation
      - windows
  - title: WScript Execution of Startup Script with Campaign Identifier
    description: Detects Windows Script Host executing scripts located in the Startup folder containing the campaign identifier zz9911.
    platform: sigma
    severity: high
    tactics:
      - execution
      - persistence
    techniques:
      - T1059.005
      - T1547.001
    data_sources:
      - process_creation
      - windows
  - title: Hidden PowerShell Execution Spawned by Script Host
    description: Detects hidden PowerShell execution spawned by Windows Script Host involving campaign indicator zz9911.
    platform: sigma
    severity: high
    tactics:
      - execution
    techniques:
      - T1059.001
    data_sources:
      - process_creation
      - windows
rules_count: 3
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - CTI
    - IT Operations
  immediate_actions:
    - action: Isolate endpoints running affected DEUTZ updater or showing execution of zz9911 scripts.
      owner: SOC
      due: 24h
      evidence: The official updater for DEUTZ... begin to install the first beacons on devices running the software.
    - action: Block outbound HTTPS connections to deutz-diagnose.de and associated staging/collector URIs.
      owner: SOC
      due: 24h
      evidence: The scripts POST both command output and file contents to hxxps://deutz-diagnose[.]de/zz9911b/c.php.
  hunt_leads:
    - lead: Hunt for script execution originating from Windows Script Host referencing Startup folder paths or containing zz9911 strings.
      technique_id: T1059.005
      data_needed:
        - DeviceProcessEvents
        - ProcessCommandLine
        - InitiatingProcessFileName
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: explorer.exe launched a Startup VBScript through wscript.exe, which invoked campaign components and credential-discovery commands.
  mitigation_plan:
    - priority: immediate
      action: Remove persistence artifacts from all-users Startup folders, C:\ProgramData\zz9911probe\, and Group Policy startup script directories.
      owner: IT Operations
      addresses: DEUTZ SerDia supply chain malware persistence
      evidence: The updater placed scripts, zz9911.exe, and zz9911.lnk in the all-users Startup folder.
---

## Overview

In early December 2026, Microsoft Threat Intelligence investigated a software supply chain attack affecting hundreds of organizations, involving the official updater for DEUTZ SerDia engine-diagnostic software. Threat actors leveraged an agentic offensive framework, potentially an ARTEX derivative, to compromise the vendor update infrastructure and distribute credential-stealing payloads. The operation featured rapidly adaptive collection scripts revised and delivered seven times in under two hours, harvesting browser credentials, cloud tokens, VPN configurations, and local secrets.

## Attack Chain

1. **Initial Access:** Threat actors compromised the update server channel at deutz-diagnose.de, causing the DEUTZ update tool (DeutzUpdateTool.exe) to download malicious payloads instead of legitimate updates.
2. **Persistence:** The updater wrote scripts, executable files, and shortcuts into the all-users Startup folder (C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\) and created startup script registrations in Group Policy.
3. **Execution:** Upon user sign-in, Windows Explorer launched the Startup VBScript components via wscript.exe, which subsequently spawned hidden non-interactive PowerShell processes and native DLL helpers (zzd32.dll and zzd64.dll).
4. **Credential Discovery & Key Recovery:** Scripts and helper utilities performed enumeration of browser profiles, SSH keys, AWS and Git credentials, remote access settings, and decrypted browser-stored keys using Windows DPAPI operations.
5. **Staging:** Collected reconnaissance data and credential files were staged locally within C:\ProgramData\zz9911probe\ in host- and user-specific subdirectories.
6. **Exfiltration:** The scripts performed synchronous HTTPS POST requests to the compromised collector endpoint at /zz9911b/c.php, uploading base64-encoded file chunks and plain-text telemetry.

## Impact

Over a thousand devices across hundreds of enterprises received malicious payloads through the trusted update channel. The collection scripts targeted highly sensitive credentials including browser logins, cloud access keys, developer tokens, remote management configurations, and internal diagnostic application secrets, exposing organizations to potential follow-on access.

## Recommendation

- Isolate devices with confirmed malicious execution using Microsoft Defender for Endpoint or equivalent containment controls immediately.
- Block or disable the affected DEUTZ updater until verified recovery guidance is published by the vendor.
- Inspect the all-users Startup folder, C:\ProgramData\zz9911probe\, and Group Policy machine startup script directories to remove persistence artifacts.
- Revoke and rotate all locally accessible credentials, including browser-stored passwords, SSH keys, cloud access keys, and remote-access secrets from a clean administrative device.
- Enable cloud-delivered protection, tamper protection, and network protection in Microsoft Defender to block malicious artifacts and prevent C2 connections.
