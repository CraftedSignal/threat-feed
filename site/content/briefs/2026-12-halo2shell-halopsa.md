---
brief_id: brief-2026-12-28-halo2shell-halopsa
event_id: brief-2026-12-28-halo2shell-halopsa
revision: 1
activity_at: "2026-12-28T08:17:03Z"
title: 'HaloPSA: Unauthenticated Remote Code Execution via Halo2Shell'
slug: 2026-12-halo2shell-halopsa
description: An unauthenticated remote code execution exploit chain dubbed Halo2Shell affects self-hosted HaloPSA servers, allowing attackers to gain SYSTEM-level access.
date: "2026-12-28T08:17:03Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: not_observed
source_assessment:
  reliability: A
  credibility: "1"
  likelihood: very likely
has_poc: true
vendors:
  - HaloPSA
products:
  - HaloPSA
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
    evidence: An independent researcher released a working, unauthenticated exploit chain for HaloPSA, dubbed Halo2Shell.
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Staged PowerShell script run by the exploit.
references:
  - https://www.huntress.com/blog/halo2shell-halopsa
rules:
  - title: Detect Halo2Shell Exploitation Attempt
    description: Detects potential Halo2Shell exploitation by identifying the process lineage where wkhtmltoimage.exe spawns cmd.exe or powershell.exe.
    platform: sigma
    severity: high
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

### Overview
On December 27, 2026, an independent researcher publicly disclosed an exploit chain for HaloPSA, dubbed Halo2Shell. The exploit enables an unauthenticated attacker to achieve remote code execution as NT AUTHORITY\SYSTEM on self-hosted HaloPSA servers. HaloPSA stores credentials for integrated platforms, including Microsoft 365, RMM, and payment systems, posing significant risk to MSPs and their clients. On December 28, 2026, at 00:03 UTC, Halo announced it had patched the original vulnerability, though on-premises clients were instructed to remain offline while impact assessments continued.

### Attack Chain
- **Entry:** An unauthenticated POST request to /api/Tickets using specific flags bypasses access restrictions.
- **SQL Execution:** Attackers gain read and write access to the HaloPSA database via controlled SQL execution.
- **Code Execution:** Attackers inject a WebKit payload via /api/EmailTemplate/preview, which is rendered by wkhtmltoimage.exe, leading to the launch of cmd.exe and a staged PowerShell script.
- **Escalation:** The exploit abuses the IIS app pool's SeImpersonatePrivilege to elevate to SYSTEM and establish a reverse shell.

### Impact
Compromise of a self-hosted HaloPSA server allows attackers to steal credentials for integrated third-party tools, conduct phishing from a trusted domain, access sensitive business and client data, and potentially execute actions on managed devices via RMM integrations.

### Recommendation
- Take all self-hosted HaloPSA instances offline, including test and UAT servers.
- If the server cannot be taken offline, apply the WAF rules provided by Halo to block specific POST requests to /api/tickets and /api/kbarticle/vote.
- Before applying patches or cleaning the environment, preserve evidence by snapshotting the server and copying IIS logs.
- If compromise is detected, rotate all credentials, API keys, and secrets stored within the platform.
