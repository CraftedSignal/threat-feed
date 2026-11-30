---
brief_id: brief-2026-11-30-dism-powershell-web-access
event_id: brief-2026-11-30-dism-powershell-web-access
revision: 1
activity_at: "2026-11-30T18:09:13Z"
title: 'Windows DISM: PowerShell Web Access Feature Enablement'
slug: 2026-11-dism-powershell-web-access
description: This analytic detects the use of the Deployment Image Servicing and Management (DISM) tool to enable the 'WindowsPowerShellWebAccess' feature, which can be abused for unauthorized remote access.
date: "2026-11-30T18:09:13Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Detection logic verified against standard DISM usage patterns.
vendors:
  - Microsoft
products:
  - Windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1548
    technique_name: Abuse Elevation Control Mechanism
    subtechnique_id: T1548.002
    subtechnique_name: Bypass User Account Control
    evidence: The detection monitors for 'dism.exe' command-line executions containing '/enable-feature' and '/online' parameters specifically targeting the PowerShell Web Access component.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_dism_install_powershell_web_access.yml
  - https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-241a
rules:
  - title: Detect Windows PowerShell Web Access Installation via DISM
    description: Detects the use of dism.exe to enable the WindowsPowerShellWebAccess feature, which may indicate an attempt to establish unauthorized remote access.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
      - persistence
      - privilege_escalation
    techniques:
      - T1548.002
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
    - action: Deploy the Sigma detection rule to monitor for unauthorized feature enablement.
      owner: Detection Engineering
      due: 48h
      evidence: Detection logic derived from documented DISM abuse patterns.
  hunt_leads:
    - lead: Investigate all instances of dism.exe executing with /enable-feature parameters in the environment.
      technique_id: T1548.002
      data_needed:
        - Sysmon Event ID 1
        - Process creation events
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: The source document highlights DISM feature enablement as an attack vector for PowerShell Web Access.
---

## Overview

The Deployment Image Servicing and Management (DISM) tool can be abused to enable the 'WindowsPowerShellWebAccess' feature. Enabling this feature via the command line can facilitate remote PowerShell command execution, potentially providing attackers with unauthorized access to a system. This detection monitors for process execution of 'dism.exe' using specific arguments to enable this feature.

## Impact

If confirmed malicious, enabling PowerShell Web Access provides an attacker with a remote access vector, which can lead to further exploitation, system compromise, or network lateral movement.

## Recommendation

Monitor process creation logs for 'dism.exe' execution with arguments enabling the 'WindowsPowerShellWebAccess' feature. Ensure EDR logs include process command-line arguments and parent process metadata for investigation. Filter legitimate administrative activity where DISM is used for authorized system feature management.
