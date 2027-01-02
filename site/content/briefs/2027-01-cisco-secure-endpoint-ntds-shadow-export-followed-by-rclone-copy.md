---
brief_id: brief-2027-01-02-cisco-secure-endpoint-ntds-shadow-export-followed-by-rclone-copy
event_id: brief-2027-01-02-cisco-secure-endpoint-ntds-shadow-export-followed-by-rclone-copy
revision: 1
activity_at: "2027-01-02T06:55:18Z"
title: 'Cisco Secure Endpoint: NTDS Shadow Export Followed by Rclone Copy Detection Analytic'
slug: 2027-01-cisco-secure-endpoint-ntds-shadow-export-followed-by-rclone-copy
description: Splunk security content published a detection analytic correlating Cisco Secure Endpoint Behavioral Protection alerts for NTDS shadow copy export followed by an rclone copy command naming the exported file.
date: "2027-01-02T06:55:18Z"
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
  validation_status: Checked against supplied Splunk ESCU YAML content.
tags:
  - credential-access
  - exfiltration
  - endpoint
  - splunk
  - detection
vendors:
  - Cisco
  - Microsoft
products:
  - Active Directory
  - Secure Endpoint
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1003
    technique_name: OS Credential Dumping
    subtechnique_id: T1003.003
    subtechnique_name: NTDS
    evidence: This analytic detects an NTDS shadow export alert followed by an rclone copy command that names the exact exported file, by correlating Cisco Secure Endpoint Behavioral Protection alerts on the same endpoint and actor.
    confidence_band: high
  - tactic_id: TA0010
    tactic_name: Exfiltration
    technique_id: T1048
    technique_name: Exfiltration Over Alternative Protocol
    evidence: This analytic detects an NTDS shadow export alert followed by an rclone copy command that names the exact exported file, by correlating Cisco Secure Endpoint Behavioral Protection alerts on the same endpoint and actor.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/cisco_secure_endpoint___ntds_shadow_export_followed_by_rclone_copy.yml
  - https://docs.amp.cisco.com/en/SecureEndpoint/Secure%20Endpoint%20User%20Guide.pdf
  - https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-R2-and-2012/cc788055(v=ws.11)
  - https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/deploy/simplified-administration-appendix
  - https://attack.mitre.org/techniques/T1003/003/
  - https://attack.mitre.org/techniques/T1048/
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Implement the Splunk detection analytic for Cisco Secure Endpoint NTDS shadow export followed by rclone copy using the provided search logic.
      owner: Detection Engineering
      due: 48h
      evidence: Splunk detection rule id bcf73913-f69a-47b8-9170-b4e9e2682de7
  hunt_leads:
    - lead: Hunt for correlated Cisco Secure Endpoint Behavioral Protection alerts where an NTDS export signature is followed within ten minutes by an rclone copy or sync command referencing the exported file.
      technique_id: T1003.003
      data_needed:
        - Cisco Secure Endpoint Behavioral Protection Threat Detection logs
        - Process command line arguments
        - File creation telemetry
      priority: high
      confidence: high
      disposition: convert_to_detection
      evidence: This analytic detects an NTDS shadow export alert followed by an rclone copy command that names the exact exported file, by correlating Cisco Secure Endpoint Behavioral Protection alerts on the same endpoint and actor.
  mitigation_plan:
    - priority: short_term
      action: Review endpoint protection audit trails and response actions to ensure behavioral protection blocks unauthorized volume shadow copy exports and utility-based data exfiltration.
      owner: SOC
      addresses: T1003.003
      evidence: In Protect mode, a Behavioral Protection response can kill or quarantine an earlier stage, so this search requires each later alert to have actually appeared.
  gaps:
    - Environment-specific macro configurations for Cisco Secure Endpoint logs need definition in Splunk.
---

## Overview

Splunk published a detection rule designed to identify potential credential database collection followed by data exfiltration. The analytic correlates Cisco Secure Endpoint Behavioral Protection alerts on the same endpoint and actor. Specifically, it looks for an NTDS shadow export event followed within a ten-minute window by an rclone copy or sync command targeting the exact exported file path. The detection relies on specific signature IDs from Cisco Secure Endpoint Behavioral Protection Threat Detection logs.

## Attack Chain

- An actor initiates an NTDS shadow export event on a Windows domain controller using volume shadow copy operations.
- Within a ten-minute window, the same actor executes an rclone command using the copy or sync arguments, specifying the exact exported NTDS file path as the source.

## Impact

Indicates potential post-exploitation activity involving Active Directory database extraction and attempted exfiltration using utility tools like rclone. Note that the command execution does not prove transfer completion; analysts must inspect remote destinations, network telemetry, and prevention action logs.

## Recommendation

- Configure and ingest Cisco Secure Endpoint Behavioral Protection Threat Detection alerts into Splunk using the Cisco Security Cloud App.
- Review endpoint audit logs and behavioral protection actions to verify whether prevention rules killed or quarantined the execution stages before concluding a successful transfer occurred.
- Investigate transfer destinations and operator change records when legitimate domain controller media creation or backup processes trigger this behavior.
