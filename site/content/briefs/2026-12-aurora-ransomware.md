---
brief_id: brief-2026-12-17-aurora-ransomware
event_id: brief-2026-12-17-aurora-ransomware
revision: 1
activity_at: "2026-12-17T19:04:19Z"
title: 'Aurora Ransomware: VPN Initial Access and Network Encryption'
slug: 2026-12-aurora-ransomware
description: Huntress identified an Aurora ransomware incident in the legal sector, tracing the attack from initial VPN access to the encryption of network shares.
date: "2026-12-17T19:04:19Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: All facts verified against provided source text.
tags:
  - ransomware
  - vpn-access
  - lateral-movement
  - encryption
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1133
    technique_name: External Remote Services
    evidence: Attackers accessed the environment through a VPN.
    confidence_band: high
  - tactic_id: TA0008
    tactic_name: Lateral Movement
    technique_id: T1021
    technique_name: Remote Services
    evidence: We observed the installation of a reverse tunnel and the use of Windows Remote Management (WinRM) and Remote Desktop Protocol (RDP) during the attack.
    confidence_band: high
  - tactic_id: TA0040
    tactic_name: Impact
    technique_id: T1486
    technique_name: Data Encrypted for Impact
    evidence: During the attack, the threat actor appended the .aurora extension to affected files.
    confidence_band: high
references:
  - https://www.huntress.com/blog/aurora-ransomware
iocs:
  - type: ip
    value: 144.172.86.184
  - type: ip
    value: 136.0.213.165
ioc_counts:
  ip: 2
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Block C2 IP 136.0.213.165 at perimeter firewalls
      owner: SOC
      due: 24h
      evidence: Observed C2 communication for reverse-tunnel.
    - action: Audit VPN logs for connections originating from 144.172.86.184
      owner: SOC
      due: 24h
      evidence: Observed initial access via VPN.
  hunt_leads:
    - lead: Search host-level logs for signs of unauthorized reverse tunneling agents or services.
      technique_id: T1071
      data_needed:
        - Process creation events
        - Network connection logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Attackers installed a reverse tunnel.
---

## Overview

Huntress analysts investigated a ransomware incident in November 2026 involving the Aurora ransomware (also known as Aur0ra, Animus, or OneKeyLocker). The threat actor gained initial access via a VPN, established a reverse tunnel, and leveraged Windows Remote Management (WinRM) and Remote Desktop Protocol (RDP) to facilitate lateral movement. The attackers encrypted network shares remotely. The recovered ransomware binary contains strings indicating potential support for Windows, Linux, and ESXi environments, although the investigation was limited by the late deployment of security tooling.

## Attack Chain

1. Initial access gained via VPN.
2. Persistence established through the installation of a reverse tunnel.
3. Lateral movement performed using Windows Remote Management (WinRM) and Remote Desktop Protocol (RDP).
4. Deployment of ransomware to target network shares.
5. Execution of encryption on network shares.
6. Appendage of the .aurora extension to affected files and delivery of the !!!README!!!DO_NOT_DELETE.txt ransom note.

## Impact

Encryption of network-accessible files and shares within the organization, resulting in operational disruption. The full scope of data exfiltration remains unknown.

## Recommendation

- Audit and harden VPN configurations to ensure strong authentication and restricted access.
- Monitor for the execution of unusual tunnel or proxy tools within the environment.
- Review RDP and WinRM authentication logs for unauthorized or unexpected remote access patterns.
- Ensure EDR solutions are deployed across all endpoints to maintain visibility, as limited logs post-intrusion hampered full reconstruction of this event.
