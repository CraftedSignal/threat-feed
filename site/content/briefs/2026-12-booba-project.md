---
brief_id: brief-2026-12-15-booba-project
event_id: brief-2026-12-15-booba-project
revision: 1
activity_at: "2026-12-15T16:02:01Z"
title: 'Booba Project: Double Extortion Targeting Healthcare'
slug: 2026-12-booba-project
description: Booba Project (CL-CRI-1316) is a financially motivated double-extortion ransomware group that primarily targets healthcare and public infrastructure.
date: "2026-12-15T16:02:01Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://unit42.paloaltonetworks.com/booba-project-extortion/
  observed_at: "2026-12-15T16:02:01Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
tags:
  - ransomware
  - double-extortion
  - healthcare
affected_os:
  - Windows
  - Linux
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1133
    technique_name: External Remote Services
    evidence: Initial access and lateral movement typically rely on compromised credentials (obtained from infostealer logs), exposed Remote Desktop Protocol (RDP) instances or compromised VPN access.
    confidence_band: high
  - tactic_id: TA0008
    tactic_name: Lateral Movement
    technique_id: T1021.001
    technique_name: Remote Desktop Protocol
    evidence: Once inside, operators use RDP and Windows Management Instrumentation (WMI) for lateral movement.
    confidence_band: high
  - tactic_id: TA0008
    tactic_name: Lateral Movement
    technique_id: T1047
    technique_name: Windows Management Instrumentation
    evidence: Once inside, operators use RDP and Windows Management Instrumentation (WMI) for lateral movement.
    confidence_band: high
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1486
    technique_name: Data Encrypted for Impact
    evidence: Encrypted files are appended with the [.booba] extension, accompanied by a [booba.txt] ransom note.
    confidence_band: high
references:
  - https://unit42.paloaltonetworks.com/booba-project-extortion/
action_plan:
  hunt_leads:
    - lead: Identify successful authentication events to VPN or RDP gateways originating from unknown or unusual IP addresses, specifically looking for spikes that may indicate compromised credential usage.
      technique_id: T1133
      data_needed:
        - Authentication logs
        - VPN connection logs
        - RDP gateway logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Initial access and lateral movement typically rely on compromised credentials (obtained from infostealer logs), exposed Remote Desktop Protocol (RDP) instances or compromised VPN access.
    - lead: Monitor for anomalous RDP sessions originating from internal endpoints (non-administrative workstations) toward servers, which could indicate lateral movement.
      technique_id: T1021.001
      data_needed:
        - Network flow logs
        - Endpoint RDP session logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Once inside, operators use RDP and Windows Management Instrumentation (WMI) for lateral movement.
    - lead: Search for abnormal WMI activity (e.g., process creation via wmic.exe or WMI objects) executing on multiple hosts in short succession, particularly when triggered by remote accounts.
      technique_id: T1047
      data_needed:
        - Endpoint process execution logs
        - WMI provider activity logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Once inside, operators use RDP and Windows Management Instrumentation (WMI) for lateral movement.
    - lead: Scan file system events for the creation of files with the .booba extension or the appearance of booba.txt files in user directories.
      technique_id: T1486
      data_needed:
        - File system integrity logs
        - Endpoint detection and response (EDR) file event logs
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: Encrypted files are appended with the [.booba] extension, accompanied by a [booba.txt] ransom note.
---

## Overview
Unit 42 is tracking an emerging cybercriminal cluster designated CL-CRI-1316, operating under aliases including Booba Project, Booba Team, or Booba. First observed in mid-2026, the group specializes in double-extortion ransomware, having scaled from a handful of victims in the summer to nearly 100 claimed compromises by December 2026. The group does not appear to operate a Ransomware-as-a-Service (RaaS) model and is believed to function as a private, invite-only network.

## Attack Chain
Initial access and lateral movement typically rely on compromised credentials (from infostealer logs), exposed Remote Desktop Protocol (RDP) instances, or compromised VPN access. Once internal, the group uses RDP and Windows Management Instrumentation (WMI) for lateral movement. The group exfiltrates sensitive data before deploying an encryptor that appends files with the [.booba] extension and drops a [booba.txt] ransom note. 

## Impact
Booba Project has targeted healthcare organizations, local government, utility providers, education, and legal entities. In healthcare, the group exploits resource-constrained IT environments to exfiltrate protected health information (PHI) and halt operations. Double-extortion tactics impose significant regulatory exposure and potential mandatory breach notification requirements, regardless of ransom payment or system recovery.

## Recommendation
- Enforce clinical vs. administrative network segmentation to isolate clinical care systems and medical devices.
- Audit and harden remote access using phishing-resistant Multi-Factor Authentication (MFA) on all VPNs and vendor portals.
- Eliminate public-facing RDP access.
- Validate offline, immutable backups covering Windows and Linux infrastructure via recent test restorations.
- Align internal compliance, legal, and communications teams on an actionable breach notification workflow.
