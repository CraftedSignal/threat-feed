---
brief_id: brief-2026-12-02-neural-override
event_id: brief-2026-12-02-neural-override
revision: 1
activity_at: "2026-12-02T15:55:37Z"
title: 'Neural Override: Python RAT with AI-Powered Attack Planning'
slug: 2026-12-neural-override
description: Neural Override is an autonomous Python-based Windows RAT that uses Telegram for command-and-control and LLM integration to select and execute malicious actions.
date: "2026-12-02T15:55:37Z"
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
tags:
  - AI
  - API
  - DDoS
  - ICS
  - Python
  - Telegram
  - Windows
vendors:
  - Microsoft
products:
  - Windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1547
    technique_name: Boot or Logon Autostart Execution
    evidence: The malware sets up persistence through registry entries, scheduled tasks, a Windows service, and copying files to startup folders.
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071
    technique_name: Application Layer Protocol
    evidence: The Trojan is controlled through Telegram and uses OpenRouter API for communication.
references:
  - https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
iocs:
  - type: hash_sha256
    value: 7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e
  - type: hash_sha256
    value: e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9
  - type: hash_sha256
    value: cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0
  - type: hash_sha256
    value: fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1
  - type: hash_sha256
    value: bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d
  - type: hash_sha256
    value: 5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657
ioc_counts:
  hash_sha256: 6
action_plan:
  hunt_leads:
    - lead: Identify persistence mechanisms associated with 'SystemHelper' by searching for specific registry modifications, scheduled task creation, or service installations referencing 'SystemHelper.exe' or 'SystemHelper.py'.
      technique_id: T1547
      data_needed:
        - Windows Registry event logs
        - Scheduled task creation logs
        - Windows Service installation logs
        - File system creation events in startup directories
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The malware sets up persistence through registry entries, scheduled tasks, a Windows service, and copying files to startup folders, specifically naming them 'SystemHelper'.
    - lead: Monitor for anomalous outbound network connections to 'api.telegram.org' and 'openrouter.ai' originating from Python interpreter processes or unexpected Windows binaries.
      technique_id: T1071
      data_needed:
        - Network flow logs
        - DNS query logs
        - Process-to-network connection logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The Trojan is controlled through Telegram and uses OpenRouter API for communication.
---

## Overview
Neural Override is a Python-based remote access Trojan (RAT) designed for Windows systems. It utilizes Telegram as a command-and-control channel and integrates with large language models via the OpenRouter API to autonomously plan and execute attacks. While the framework includes modular support for SCADA-related commands, the required protocol-level code for industrial systems has not been identified.

## Attack Chain
- Deployment: The malware resides on Windows hosts as a Python script or bundled executable.
- Command and Control: It uses Telegram for C2 communications.
- Autonomous Execution: An `autopilot_loop()` function executes every 300 seconds, collecting system state (processes, disk usage, network information) and sending it to an LLM via the OpenRouter API to receive an attack plan.
- Functionality: The malware implements ransomware, persistent routines in the registry and startup folders, credential theft from Chrome databases, and DDoS attack capabilities.

## Impact
The malware can perform file encryption, exfiltrate credentials, and participate in DDoS activities. A significant portion of the codebase functions as stubs or runtime delegates to the LLM, indicating an evolving framework that may increase its capabilities through LLM-assisted code generation.

## Recommendation
- Monitor for outbound connections to api.telegram[.]org and openrouter[.]ai from Windows hosts, particularly from Python processes.
- Investigate the presence of files or services named 'SystemHelper' within Windows startup, system directories, or registry Run keys.
- Watch for execution of 'scada_commander.py' in process creation logs.
