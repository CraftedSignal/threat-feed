---
brief_id: brief-2026-12-15-deutz-supply-chain
event_id: brief-2026-12-15-deutz-supply-chain
revision: 1
activity_at: "2026-12-15T16:01:37Z"
title: 'Deutz AG: SerDia engine-diagnostic software supply chain attack'
slug: 2026-12-deutz-supply-chain
description: Threat actors compromised the domain deutz-diagnose.de to distribute credential-stealing malware via malicious updates to SerDia diagnostic software.
date: "2026-12-15T16:01:37Z"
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
  validation_status: Content reviewed against SecurityWeek article.
tags:
  - supply-chain-attack
  - credential-theft
  - windows
vendors:
  - Deutz
products:
  - SerDia
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1195
    technique_name: Supply Chain Compromise
    subtechnique_id: T1195.002
    subtechnique_name: Compromise Software Supply Chain
    evidence: Hackers targeted a hosting service the German industrial engine manufacturer uses for distributing updates for SerDia, its official engine-diagnostic software.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1547
    technique_name: Boot or Logon Autostart Execution
    subtechnique_id: T1547.001
    subtechnique_name: Registry Run Keys / Startup Folder
    evidence: Persistence and malware execution were achieved through the all-users Startup folder and through a script.
    confidence_band: high
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1005
    technique_name: Data from Local System
    evidence: The hackers deployed multiple Visual Basic Script (VBScript) files designed to harvest data from browsers... Windows’s credential manager, DPAPI files, service-account credential stores, registry hives, VPNs, email clients, and remote access tools.
    confidence_band: high
references:
  - https://www.securityweek.com/supply-chain-attack-on-engine-manufacturer-impacts-hundreds-of-organizations/
iocs:
  - type: domain
    value: deutz-diagnose.de
ioc_counts:
  domain: 1
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Block the domain deutz-diagnose.de at the enterprise network perimeter.
      owner: SOC
      due: 1h
      evidence: The domain is confirmed compromised and used for both malicious distribution and data exfiltration.
    - action: Suspend the SerDia updater in all deployment shares and internal software-distribution workflows.
      owner: IT Operations
      due: 4h
      evidence: Microsoft advised to block or disable the affected updater until the vendor publishes verified recovery guidance.
  hunt_leads:
    - lead: Identify systems that have communicated with deutz-diagnose.de since December 2, 2026.
      technique_id: T1195.002
      data_needed:
        - DNS query logs
        - Proxy logs
        - Firewall connection logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Microsoft observed infections beginning December 2.
    - lead: Search for files created in the all-users Startup folder ('C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp') related to SerDia or unknown VBScript files.
      technique_id: T1547.001
      data_needed:
        - Endpoint File System monitoring
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Persistence and malware execution were achieved through the all-users Startup folder.
  mitigation_plan:
    - priority: immediate
      action: Isolate affected hosts from the production network.
      owner: SOC
      addresses: Compromised SerDia installations
      evidence: Microsoft advises to isolate the potentially affected devices.
---

## Overview

Threat actors compromised the domain 'deutz-diagnose.de', which is used by Deutz AG to distribute updates for its SerDia engine-diagnostic software. The compromised infrastructure pushed malicious payloads to enterprise devices. Microsoft observed initial infections on December 2, 2026, and wide-scale distribution on December 3, 2026. The campaign likely utilized an agentic offensive framework to automate the deployment and revision of collection scripts, allowing attackers to modify data-harvesting logic in near real-time.

## Attack Chain

1. Compromise of the 'deutz-diagnose.de' update domain.
2. Injection of malicious scripts and payloads into the legitimate SerDia updater path.
3. Execution of the malicious SerDia updater on target enterprise systems.
4. Creation of persistence via the all-users Windows Startup folder and VBScript injection.
5. Execution of VBScript payloads to harvest credentials, browser session cookies, and configuration files.
6. Exfiltration of stolen data back to the compromised 'deutz-diagnose.de' domain.

## Impact

Over a thousand devices across hundreds of enterprises were infected. The malware is designed to harvest extensive sensitive data, including browser cookies, logins, SSH keys, VPN configurations, cloud-access tokens (AWS, Kubernetes, Docker, NPM), and SerDia license files.

## Recommendation

- Immediately isolate potentially affected devices and remove persistence mechanisms (Startup folder scripts).
- Rotate credentials, session tokens, and SSH/cloud keys for all accounts present on compromised devices.
- Disable the SerDia updater in software-distribution workflows, deployment shares, and internal mirrors until the vendor provides verified recovery guidance.
- Review all endpoints that received payloads, as scripts may execute upon future user sign-ins.
- Rebuild compromised endpoints to ensure complete removal of artifacts.
