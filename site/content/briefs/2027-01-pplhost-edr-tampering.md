---
brief_id: brief-2027-01-02-pplhost-edr-tampering
event_id: brief-2027-01-02-pplhost-edr-tampering
revision: 1
activity_at: "2027-01-02T06:30:55Z"
title: 'Windows Protected Process Light: EDR Tampering via PPLhost'
slug: 2027-01-pplhost-edr-tampering
description: Researchers developed a proof-of-concept tool called PPLhost to demonstrate how administrative privileges can be used to bypass Windows Protected Process Light (PPL) protections via service downgrades and custom service routines.
date: "2027-01-02T06:30:55Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Checked against Unit 42 technical report.
has_poc: true
tags:
  - EDR
  - LSASS
  - Protected Process Light
  - Proof of Concept
  - Windows
vendors:
  - Microsoft
products:
  - Service Control Manager
  - Windows
  - Windows Telephony Server
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1562
    technique_name: Impair Defenses
    subtechnique_id: T1562.001
    subtechnique_name: Disable or Modify Tools
    evidence: Using this technique, we were able to successfully run shellcode as PPL, dump LSASS memory and terminate protected EDR processes.
    confidence_band: high
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1003
    technique_name: OS Credential Dumping
    subtechnique_id: T1003.001
    subtechnique_name: LSASS Memory
    evidence: Figure 4. Successful execution of PPLhost for LSASS memory dump.
    confidence_band: high
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1574
    technique_name: Hijack Execution Flow
    subtechnique_id: T1574.002
    subtechnique_name: DLL Side-Loading
    evidence: This technique involves downgrading a service to a vulnerable version, rendering patches ineffective. By overwriting a dynamic-link library (DLL) value in the registry of the service path, it is possible to reintroduce known vulnerabilities that have existing exploits.
    confidence_band: high
references:
  - https://unit42.paloaltonetworks.com/bypassing-windows-ppl-pplhost/
rules:
  - title: Suspicious Windows Service Registry Modification for PPL Bypass
    description: Detects modifications to Windows service registry settings such as ServiceDll or LaunchProtected, which can be exploited in BYOVSDLL or custom service routine attacks to bypass PPL.
    platform: sigma
    severity: medium
    tactics:
      - privilege_escalation
    techniques:
      - T1543.003
    data_sources:
      - registry_set
      - windows
  - title: Svchost.exe Execution from Non-Standard Directory
    description: Detects the execution of svchost.exe from a path outside of System32 or SysWOW64, which may indicate a Bring Your Own svchost technique to bypass PPL mitigations.
    platform: sigma
    severity: high
    tactics:
      - defense_evasion
    techniques:
      - T1036
    data_sources:
      - process_creation
      - windows
rules_count: 2
action_plan:
  priority: elevated
  owners:
    - SOC
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Enable Windows Credential Guard to protect credentials stored in LSASS.
      owner: IT Operations
      due: 7d
      evidence: Windows Credential Guard uses virtualization-based security (VBS) to run a separate component... completely inaccessible to standard VTL 0 user-mode or kernel-mode code.
  hunt_leads:
    - lead: Hunt for administrative modifications to service configuration registry values such as LaunchProtected, ServiceDll, ObjectName, and RequiredPrivileges.
      technique_id: T1574
      data_needed:
        - Registry modification telemetry
        - Service configuration audit logs
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: Modifying ServiceDll and other critical service settings
    - lead: Hunt for executions of svchost.exe originating from non-standard or suspicious file paths.
      technique_id: T1574
      data_needed:
        - Process creation logs
        - Command-line parameters
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: Starting svchost.exe from a suspicious path
    - lead: Hunt for unauthorized or anomalous handle creation attempts against protected processes like LSASS and EDR agents.
      technique_id: T1003.001
      data_needed:
        - Process handle access logs
        - Endpoint security telemetry
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Creating handles to sensitive processes
  mitigation_plan:
    - priority: medium_term
      action: Enable Windows Credential Guard across enterprise hosts to mitigate credential theft risks against LSASS.
      owner: IT Operations
      addresses: Windows LSASS credential dumping
      evidence: Windows Credential Guard uses virtualization-based security (VBS) to run a separate component... completely inaccessible to standard VTL 0 user-mode or kernel-mode code.
  gaps:
    - No vendor-supplied patches are provided because the behavior requires prior administrative privileges.
---

## Overview

Researchers analyzed the Windows Protected Process Light (PPL) security mechanism and developed a proof-of-concept tool named PPLhost to assess its effectiveness. PPL is designed to prevent unauthorized processes from altering or accessing the memory of critical system and security services, such as LSASS and endpoint detection and response (EDR) agents, even if an administrative account is compromised. PPLhost implements two novel techniques that require administrative privileges: Bring Your Own Vulnerable Service DLL (BYOVSDLL), which involves downgrading a service to a vulnerable version to tamper with EDR agents and execute code as PPL, and Custom Service Routine, which utilizes a customized service entry point to enable LSASS memory dumping. Microsoft noted that because these techniques require administrative rights, they do not cross a security servicing boundary.

## Attack Chain

- The attacker compromises an administrative account on a Windows system.
- The attacker performs a service downgrade by overwriting a dynamic-link library value in the registry of a service path and installing a signed catalog file from an older Windows installation (BYOVSDLL) or uses an older binary that predates the svchost.exe custom ServiceMain mitigation.
- The attacker modifies the service configuration parameters in the registry, including LaunchProtected, ServiceDll, ObjectName, and RequiredPrivileges.
- The attacker restarts the modified service via the Service Control Manager to execute code or load routines under the PPL context.
- The attacker leverages the PPL execution context to dump LSASS memory or terminate protected EDR processes.

## Impact

An administrator with access to the system can bypass PPL protections, execute code as PPL, dump LSASS credentials, and terminate or impair protected EDR agents.

## Recommendation

- Enable Windows Credential Guard utilizing virtualization-based security to run LSA Isolated in Virtual Trust Level 1, protecting NTLM hashes and Kerberos tickets.
- Monitor registry modifications targeting ServiceDll and other critical service settings.
- Monitor for the execution of svchost.exe from suspicious paths.
- Monitor for the creation of handles to sensitive processes.
