---
brief_id: brief-2026-11-29-export-certificate
event_id: brief-2026-11-29-export-certificate
revision: 1
activity_at: "2026-11-29T02:54:58Z"
title: 'Windows Certificate Store: Unauthorized export-certificate PowerShell usage'
slug: 2026-11-export-certificate
description: The use of the PowerShell cmdlet 'Export-Certificate' to extract certificates from the Windows Certificate Store can indicate credential theft or preparation for man-in-the-middle attacks.
date: "2026-11-29T02:54:58Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "3"
  rating: B3
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Detection logic tested against documentation provided in the source.
tags:
  - credential-access
  - endpoint
  - windows
vendors:
  - Microsoft
products:
  - Windows Certificate Store
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0006
    tactic_name: Credential Access
    technique_id: T1649
    technique_name: Steal or Forge Authentication Certificates
    evidence: Exporting certificates is significant as it may indicate credential theft or preparation for man-in-the-middle attacks.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_steal_authentication_certificates_export_certificate.yml
rules:
  - title: Detect PowerShell Export-Certificate Cmdlet
    description: Detects the use of the PowerShell cmdlet 'export-certificate' in the command line, which may indicate unauthorized attempts to extract certificates from the Windows Certificate Store.
    platform: sigma
    severity: medium
    tactics:
      - credential_access
    techniques:
      - T1649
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
    - action: Deploy the provided Sigma rule to identify unauthorized certificate export commands.
      owner: Detection Engineering
      due: 48h
      evidence: Detection analytic for export-certificate usage.
  hunt_leads:
    - lead: Investigate PowerShell process execution history for 'export-certificate' activity that does not originate from authorized management accounts.
      technique_id: T1649
      data_needed:
        - Endpoint process logs
        - PowerShell command-line arguments
      priority: medium
      confidence: high
      disposition: convert_to_detection
      evidence: Analytics detect PowerShell cmdlets for certificate export.
---

## Overview

The PowerShell cmdlet 'Export-Certificate' can be misused to extract sensitive authentication certificates from the local Windows Certificate Store. This activity is a potential indicator of credential theft. If confirmed, an attacker could leverage these stolen certificates to impersonate users, gain unauthorized system access, or decrypt sensitive communications via man-in-the-middle attacks.

## Recommendation

- Implement monitoring for PowerShell command-line arguments containing 'export-certificate' using EDR telemetry or process creation logs (Sysmon Event ID 1, Windows Security Event ID 4688).
- Review automated administrative scripts and third-party software that legitimately perform certificate management to establish a baseline and reduce false positives.
- Investigate instances where unauthorized processes spawn shell commands containing certificate export parameters on critical endpoints.
