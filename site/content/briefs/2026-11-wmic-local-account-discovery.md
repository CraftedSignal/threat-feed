---
brief_id: brief-2026-11-30-wmic-local-account-discovery
event_id: brief-2026-11-30-wmic-local-account-discovery
revision: 1
activity_at: "2026-11-30T17:29:40Z"
title: Local Account Discovery via WMIC
slug: 2026-11-wmic-local-account-discovery
description: This detection identifies the execution of wmic.exe with the useraccount argument, which indicates potential reconnaissance by adversaries to enumerate local users.
date: "2026-11-30T17:29:40Z"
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
  likelihood: roughly even chance
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0007
    tactic_name: Discovery
    technique_id: T1087
    technique_name: Account Discovery
    subtechnique_id: T1087.001
    subtechnique_name: Local Account
    evidence: This activity is significant as it indicates potential reconnaissance efforts by adversaries to enumerate local users, which is a common step in situational awareness and Active Directory discovery.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/local_account_discovery_with_wmic.yml
  - https://attack.mitre.org/techniques/T1087/001/
rules:
  - title: Local Account Discovery With Wmic
    description: Detects the execution of wmic.exe with command-line arguments used to query local user accounts (specifically 'useraccount').
    platform: sigma
    severity: medium
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview

The wmic.exe utility can be used to query local user accounts via the 'useraccount' argument. Adversaries leverage this functionality for reconnaissance to gain situational awareness and facilitate further activities such as privilege escalation or lateral movement within an Active Directory environment.

## Attack Chain

Adversaries execute wmic.exe with specific command-line arguments (e.g., 'useraccount') to enumerate local system users. This is a common step in the Discovery tactic.

## Impact

Successful execution of this technique provides attackers with a list of local users, which can be used to inform further targeted attacks, credential harvesting, or lateral movement within the network.

## Recommendation

- Implement the provided Splunk search query using EDR telemetry that provides process-level command-line visibility.
- Ingest logs containing process GUIDs, process names, parent processes, and full command-line executions, mapped to the Endpoint data model via the Splunk Common Information Model (CIM).
- Investigate instances of this command, noting that legitimate administrative or troubleshooting activity may trigger false positives.
