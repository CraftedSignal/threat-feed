---
brief_id: brief-2026-12-15-macos-curl-google-script
event_id: brief-2026-12-15-macos-curl-google-script
revision: 1
activity_at: "2026-12-15T17:34:19Z"
title: 'macOS: Suspicious curl activity to Google Apps Script endpoints'
slug: 2026-12-macos-curl-google-script
description: Threat actors abuse legitimate Google Apps Script endpoints to host malicious payloads and command-and-control (C2) infrastructure to bypass security controls on macOS.
date: "2026-12-15T17:34:19Z"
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
  validation_status: Content verified against provided Elastic rule documentation.
tags:
  - macos
  - command-and-control
  - endpoint
vendors:
  - Google
products:
  - Google Apps Script
affected_os:
  - macOS
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1071
    technique_name: Application Layer Protocol
    subtechnique_id: T1071.001
    subtechnique_name: Web Protocols
    evidence: Threat actors abuse this legitimate service to host malicious scripts that serve as command and control endpoints.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1102
    technique_name: Web Service
    subtechnique_id: T1102.002
    subtechnique_name: Bidirectional Communication
    evidence: Threat actors utilize exposed Google Script endpoints to host payloads as Google URLs are generally whitelisted.
    confidence_band: high
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1105
    technique_name: Ingress Tool Transfer
    evidence: Detects the use of curl to a Google Script endpoint for the purpose of downloading a second stage payload or tool.
    confidence_band: high
references:
  - https://github.com/elastic/detection-rules/blob/main/rules/macos/command_and_control_suspicious_curl_to_google_app_script.toml
  - https://attack.mitre.org/techniques/T1105/
  - https://www.google.com/script/start/
iocs:
  - type: domain
    value: script.google.com
ioc_counts:
  domain: 1
rules:
  - title: Suspicious Curl to Google App Script Endpoint
    description: Detects use of curl or nscurl on macOS to connect to Google Apps Script endpoints, which may indicate payload retrieval or C2 activity.
    platform: sigma
    severity: medium
    tactics:
      - command_and_control
    techniques:
      - T1071.001
      - T1102.002
      - T1105
    data_sources:
      - process_creation
      - macos
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy the 'Suspicious Curl to Google App Script Endpoint' rule to endpoint detection coverage.
      owner: Detection Engineering
      due: 48h
      evidence: Elastic detection rule provided in source.
  hunt_leads:
    - lead: Search for curl/nscurl connections to script.google.com in historical network and process logs.
      technique_id: T1105
      data_needed:
        - process.name
        - destination.domain
        - process.command_line
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: Source documentation suggests reviewing process command lines for curl interactions with Google endpoints.
  mitigation_plan:
    - priority: short_term
      action: Review and document all authorized internal Google Apps Script business automation workflows.
      owner: IT Operations
      addresses: False positive mitigation
      evidence: Source recommends verifying sanctioned business applications to avoid false positives.
---

## Overview
Threat actors are increasingly using Google Apps Script as a platform for delivering second-stage payloads and establishing C2 communication. By leveraging Google's trusted domain reputation and SSL certificates, attackers can often bypass network security filters. This behavior manifests on macOS systems when the curl or nscurl utilities connect to Google Apps Script endpoints.

## Impact
Observed impacts include the download of unauthorized tools and the potential establishment of bidirectional communication with attacker-controlled scripts, potentially leading to system compromise or data exfiltration.

## Recommendation
- Deploy the provided detection logic to identify curl or nscurl processes connecting to script.google.com.
- Investigate the parent process of any triggered events to confirm if the activity is originating from a legitimate management tool or an unauthorized process.
- Validate that legitimate business or developer workflows are not triggering these alerts and add them to exclusion lists if necessary.
- Monitor network logs for persistent traffic to Google Apps Script domains originating from non-management processes.
