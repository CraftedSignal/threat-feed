---
brief_id: brief-2026-12-31-fake-ms-updates
event_id: brief-2026-12-31-fake-ms-updates
revision: 1
activity_at: "2026-12-31T23:17:54Z"
title: Malicious Browser Extension Campaign via Impersonated Microsoft Updates
slug: 2026-12-fake-ms-updates
description: Threat actors are distributing malicious JScript files disguised as Microsoft software updates to install data-stealing browser extensions on Windows systems.
date: "2026-12-31T23:17:54Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Content verified against provided Hackread article.
tags:
  - malware
  - browser-security
  - phishing
  - windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1547.001
    technique_name: Registry Run Keys / Startup Folder
    evidence: The malware establishes persistence through scheduled Windows tasks and startup scripts.
    confidence_band: high
references:
  - https://hackread.com/hackers-fake-microsoft-updates-data-browser-extensions/
rules:
  - title: Detect Malicious PowerShell Execution for Browser Extension Injection
    description: Detects PowerShell activity involved in the staging of browser-targeted malware, specifically looking for execution patterns that might correspond to the deployment of unauthorized browser extensions.
    platform: sigma
    severity: high
    tactics:
      - execution
    techniques:
      - T1059.003
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Deploy Sigma detection rule to monitor for suspicious PowerShell execution associated with browser extension installation.
      owner: Detection Engineering
      due: 48h
  hunt_leads:
    - lead: Search endpoint telemetry for instances of 'ChromeUpdate.exe' or unusual scheduled tasks created in the last 30 days.
      technique_id: T1547.001
      data_needed:
        - Sysmon Event ID 1 (Process Creation)
        - Scheduled Task logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The malware establishes persistence through scheduled Windows tasks and startup scripts.
---

## Overview

Researchers at Fortinet’s FortiGuard Labs identified a malware campaign that impersonates Microsoft software updates to infect Windows computers with malicious browser extensions. The campaign targets a wide range of web browsers, including Chrome, Edge, Firefox, Opera, Brave, and Arc, to facilitate the theft of banking credentials, session cookies, cryptocurrency data, and one-time passwords (OTPs). The malware also includes a remote access module capable of controlling browser instances, though this functionality was not observed in active use.

## Attack Chain

1. Initial Access: Victims are lured into executing a malicious JScript file disguised as a Microsoft software update.
2. Execution: The malware displays a fake Windows error message in Portuguese to mask background malicious activity.
3. Payload Staging: The malware utilizes DLL sideloading and PowerShell to deploy Python components and an executable identified as ChromeUpdate.exe.
4. Browser Compromise: The malware forcibly closes active browser sessions to inject a malicious extension disguised as a generic viewer.
5. Persistence: The malware establishes persistence through scheduled Windows tasks and startup scripts.
6. Exfiltration: The malicious extension contacts an attacker-controlled server to receive monitoring instructions and exfiltrate sensitive data, including screenshots, keystrokes, and session cookies.

## Impact

Impacted users face the compromise of financial accounts, cryptocurrency holdings, and session data. Stolen session cookies enable unauthorized account access, while intercepted OTPs allow attackers to bypass multi-factor authentication for fraudulent transactions.

## Recommendation

- Audit browser extensions across the organization and remove any unauthorized or suspicious software.
- Restrict the ability of users to run unknown JScript files or PowerShell scripts via Group Policy or endpoint security controls.
- Investigate systems for unauthorized scheduled tasks or startup items containing references to ChromeUpdate.exe.
- If an infection is identified, force a global password reset and revoke all active sessions for the affected user on a trusted, clean device.
