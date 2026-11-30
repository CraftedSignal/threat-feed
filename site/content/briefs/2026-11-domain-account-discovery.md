---
brief_id: brief-2026-11-30-domain-account-discovery
event_id: brief-2026-11-30-domain-account-discovery
revision: 1
activity_at: "2026-11-30T17:11:17Z"
title: Endpoint Domain Account Discovery via Dsquery
slug: 2026-11-domain-account-discovery
description: This analytic identifies the execution of the Windows dsquery utility with arguments designed to enumerate domain user accounts, a technique often used for reconnaissance in Active Directory environments.
date: "2026-11-30T17:11:17Z"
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
  validation_status: Detection logic verified against standard Windows endpoint behavior.
tags:
  - discovery
  - active-directory
  - endpoint
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1087
    technique_name: Account Discovery
    subtechnique_id: T1087.002
    subtechnique_name: Domain Account
    evidence: The following analytic identifies the execution of dsquery.exe with command-line arguments used to discover domain users.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/domain_account_discovery_with_dsquery.yml
  - https://jpcertcc.github.io/ToolAnalysisResultSheet/details/dsquery.htm
  - https://attack.mitre.org/techniques/T1087/002/
rules:
  - title: Detect Domain Account Discovery via Dsquery
    description: Detects execution of dsquery.exe with arguments intended to discover domain user accounts.
    platform: sigma
    severity: medium
    tactics:
      - discovery
    techniques:
      - T1087.002
    data_sources:
      - process_creation
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  hunt_leads:
    - lead: Monitor process creation events for dsquery.exe with suspicious arguments.
      technique_id: T1087.002
      data_needed:
        - Endpoint Process Creation (Sysmon ID 1 or Windows 4688)
      priority: medium
      confidence: medium
      disposition: convert_to_detection
      evidence: Adversaries commonly leverage this tool during the discovery phase to map out domain users.
---

## Overview

This detection analytic identifies the use of the native Windows utility dsquery.exe to perform domain account enumeration. Adversaries commonly leverage this tool during the discovery phase to map out domain users, which serves as a precursor to lateral movement, privilege escalation, or further reconnaissance within an Active Directory environment. The detection focuses on command-line arguments that explicitly target user objects.

## Recommendation

- Deploy the provided Splunk search to monitor process creation events for dsquery.exe executions containing the 'user' argument.
- Tune the detection to exclude authorized administrative or troubleshooting activity.
- Ensure EDR telemetry, specifically process names, command-line arguments, and parent process information, is ingested and mapped to the Endpoint data model in Splunk.
