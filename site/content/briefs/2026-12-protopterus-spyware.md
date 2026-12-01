---
brief_id: brief-2026-12-01-protopterus-spyware
event_id: brief-2026-12-01-protopterus-spyware
revision: 1
activity_at: "2026-12-01T11:51:11Z"
title: Protopterus Spyware Targeting Azerbaijani Civil Society
slug: 2026-12-protopterus-spyware
description: An Azerbaijan-sponsored threat actor is deploying a previously undocumented Windows spyware family named Protopterus against Azerbaijani civil society members via spear-phishing.
date: "2026-12-01T11:51:11Z"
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
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: All facts mapped to provided source content.
tags:
  - cyber-espionage
  - malware
  - spyware
  - phishing
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1566
    technique_name: Phishing
    subtechnique_id: T1566.002
    subtechnique_name: Spearphishing Link
    evidence: the malware has been distributed via spear-phishing attacks to family members and colleagues of imprisoned Azerbaijani dissidents.
    confidence_band: high
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    subtechnique_id: T1059.003
    subtechnique_name: Windows Command Shell
    evidence: VBScript that serves as a payload downloader by retrieving a PowerShell script
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1547
    technique_name: Boot or Logon Autostart Execution
    subtechnique_id: T1547.001
    subtechnique_name: Registry Run Keys / Startup Folder
    evidence: setting persistence by means of a Windows RunOnce registry key
    confidence_band: high
references:
  - https://thehackernews.com/2026/12/new-protopterus-windows-spyware-found.html
iocs:
  - type: domain
    value: m.needtowatchthelist.com
ioc_counts:
  domain: 1
rules:
  - title: Detect Execution via pcalua.exe
    description: Detects the execution of binaries via pcalua.exe, which is being used by the Protopterus downloader chain to execute payloads while potentially bypassing certain security controls.
    platform: sigma
    severity: medium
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
    - Detection Engineering
  immediate_actions:
    - action: Block access to m.needtowatchthelist.com and care-caucasus.org.ge on edge DNS and proxy infrastructure.
      owner: SOC
      due: 24h
      evidence: Identified as C2 and payload delivery domains.
  hunt_leads:
    - lead: Search for persistent artifacts in Registry RunOnce keys that point to files in unconventional locations.
      technique_id: T1547.001
      data_needed:
        - Sysmon Event ID 12/13/14
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The malware uses RunOnce keys for persistence.
---

## Overview
A previously undocumented C++ based spyware family called Protopterus has been identified targeting family members and colleagues of imprisoned Azerbaijani political dissidents. The campaign, active between November 2025 and March 2026, impersonates humanitarian and human rights organizations to lure victims into downloading malicious archives. The malware is assessed to be associated with an Azerbaijan-sponsored threat actor. 

## Attack Chain
1. The attacker initiates contact via social media (Facebook/WhatsApp) or email using a fictitious persona.
2. The target receives a fake Proton Mail email impersonating a humanitarian organization (e.g., European Endowment for Democracy) regarding a funding opportunity.
3. The victim is directed to download a RAR archive from a link that redirects to a compromised humanitarian website (care-caucasus.org[.]ge).
4. The archive contains a Visual Basic Script (VBScript) that acts as a downloader.
5. The VBScript fetches a PowerShell script from the remote server.
6. The PowerShell script delivers and executes "previewer.exe" using the legitimate Windows binary "pcalua.exe".
7. The malware achieves persistence via a Windows RunOnce registry key and initiates C2 communication.

## Impact
Protopterus provides attackers with persistent access to the victim's machine. Capabilities include system profiling, keystroke logging, screenshot capture, clipboard harvesting, audio recording, and the remote execution of commands. The malware proactively deletes itself after 2.5 hours of exfiltration or if analysis tools such as IDA Pro or Wireshark are detected.

## Recommendation
- Implement monitoring for suspicious use of pcalua.exe to launch unknown or unconventional binaries.
- Hunt for persistence mechanisms in Windows RunOnce registry keys.
- Block and monitor traffic to the identified C2 domain and hosting infrastructure.
- Provide security awareness training to personnel regarding spear-phishing techniques that leverage fake funding opportunities.
