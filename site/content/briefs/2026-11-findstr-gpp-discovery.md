---
brief_id: brief-2026-11-30-findstr-gpp-discovery
event_id: brief-2026-11-30-findstr-gpp-discovery
revision: 1
activity_at: "2026-11-30T18:14:08Z"
title: Windows Findstr GPP credential discovery
slug: 2026-11-findstr-gpp-discovery
description: This analytic identifies the misuse of the findstr utility to scan the SYSVOL directory for Group Policy Preferences (GPP) credentials, a technique used for privilege escalation.
date: "2026-11-30T18:14:08Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - credential-access
  - discovery
  - windows
  - ad-security
vendors:
  - Microsoft
products:
  - Group Policy Preferences
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1552.006
    technique_name: Group Policy Preferences
    evidence: The following analytic detects the use of the findstr command to search for unsecured credentials in Group Policy Preferences (GPP).
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_findstr_gpp_discovery.yml
  - https://attack.mitre.org/techniques/T1552/006/
  - https://support.microsoft.com/en-us/topic/ms14-025-vulnerability-in-group-policy-preferences-could-allow-elevation-of-privilege-may-13-2014-60734e15-af79-26ca-ea53-8cd617073c30
rules:
  - title: Detect Windows findstr GPP discovery
    description: Detects the use of findstr.exe to search for cpassword strings within the SYSVOL directory, indicative of credential discovery in GPP.
    platform: sigma
    severity: medium
    tactics:
      - credential_access
    techniques:
      - T1552.006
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
    - action: Deploy the Sigma rule to detect findstr usage targeting SYSVOL/cpassword
      owner: Detection Engineering
      due: 48h
      evidence: Analytic provided in splunk-escu
  hunt_leads:
    - lead: Review historical logs for findstr.exe execution targeting SYSVOL
      technique_id: T1552.006
      data_needed:
        - Endpoint process execution logs
        - Command-line arguments
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: Search query provided in source
---

## Overview

The findstr utility is used by attackers to search for unsecured credentials within Group Policy Preferences (GPP) stored in the SYSVOL directory. By searching for the string cpassword, attackers can recover plaintext credentials previously stored by Group Policy, potentially leading to unauthorized access and privilege escalation within Active Directory environments.

## Impact

Successful discovery of GPP credentials allows an attacker to retrieve embedded account passwords. This significantly increases the risk of lateral movement and privilege escalation within the domain.

## Recommendation

Detection engineers should deploy monitoring for findstr.exe execution with command-line arguments referencing SYSVOL and cpassword. Because administrators may use this utility for legitimate credential audits, SOC teams should establish an allowlist for authorized administrative scripts and tools.

### Detection Engineering
- Enable process creation logging (e.g., Sysmon Event ID 1) across all domain endpoints.
- Normalize endpoint telemetry using the CIM 'Processes' data model to ensure detection coverage.
- Monitor for findstr.exe usage targeting the SYSVOL path and containing the 'cpassword' string.
