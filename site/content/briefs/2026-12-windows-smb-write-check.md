---
brief_id: brief-2026-12-15-windows-smb-write-check
event_id: brief-2026-12-15-windows-smb-write-check
revision: 1
activity_at: "2026-12-15T16:19:14Z"
title: Windows SMB Share Write Check With Random Temporary Names
slug: 2026-12-windows-smb-write-check
description: This analytic detects potential share discovery by identifying Windows Security Event ID 5145 entries for write access to 10-character random file names across multiple shares within 15 minutes.
date: "2026-12-15T16:19:14Z"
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
    technique_id: T1135
    technique_name: Network Share Discovery
    evidence: These access checks can indicate share discovery before staging files or moving laterally.
  - tactic_id: TA0008
    tactic_name: Lateral Movement
    technique_id: T1021.002
    technique_name: SMB/Windows Admin Shares
    evidence: These access checks can indicate share discovery before staging files or moving laterally.
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_smb_share_write_check_with_random_temporary_names.yml
  - https://attack.mitre.org/software/S0488/
  - https://attack.mitre.org/techniques/T1021/002/
  - https://attack.mitre.org/techniques/T1135/
  - https://github.com/Pennyw0rth/NetExec/blob/main/nxc/protocols/smb.py#L1669
rules:
  - title: Windows SMB Share Write Check With Random Temporary Names
    description: Detects SMB write access checks for temporary 10-character names across multiple shares using Windows Security Event ID 5145.
    platform: sigma
    severity: medium
    tactics:
      - discovery
      - lateral_movement
    techniques:
      - T1021.002
      - T1135
    data_sources:
      - object_access
      - windows
rules_count: 1
---

## Overview
This detection identifies SMB share write access checks for temporary filenames across multiple shares on a host within a 15-minute window. This pattern is associated with NetExec share write checks, which may be used for share discovery prior to staging files or moving laterally. This activity is identified using Windows Security Event ID 5145 (Object Access).

## Attack Chain
- **Discovery**: Attacker uses write access checks to identify accessible network shares.
- **Lateral Movement**: Potential preparation for subsequent lateral movement or file staging.

## Impact
This activity suggests an attempt to locate writable assets on a host. File creation, modification, or deletion is not confirmed by this detection.

## Recommendation
- Enable 'Audit Detailed File Share' for success and failure in Windows Group Policy.
- Ingest Event ID 5145 using the Splunk Add-on for Microsoft Windows.
- Ensure that RelativeTargetName, AccessMask, ShareName, client IP, and subject user are extracted from security logs.
- Tune to exclude known administrative or backup tools that create temporary 10-character files on multiple shares.
