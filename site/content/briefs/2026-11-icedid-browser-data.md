---
brief_id: brief-2026-11-30-icedid-browser-data
event_id: brief-2026-11-30-icedid-browser-data
revision: 1
activity_at: "2026-11-30T17:29:17Z"
title: 'IcedID malware: Exfiltration of browser data via archived files'
slug: 2026-11-icedid-browser-data
description: The IcedID malware tracks and exfiltrates browser data by creating archived files named 'passff.tar' and 'cookie.tar', indicating that sensitive browser information has been staged for exfiltration.
date: "2026-11-30T17:29:17Z"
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
  - IcedID
  - malware
  - data-exfiltration
  - endpoint
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0009
    tactic_name: Collection
    technique_id: T1560.001
    technique_name: Archive via Utility
    subtechnique_id: T1560.001
    subtechnique_name: Archive via Utility
    evidence: The following analytic detects the creation of suspicious files named passff.tar and cookie.tar, which are indicative of archived stolen browser information such as history and cookies on a machine compromised with IcedID.
    confidence_band: high
references:
  - https://www.cisecurity.org/insights/white-papers/security-primer-icedid
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/icedid_exfiltrated_archived_file_creation.yml
rules:
  - title: Detect IcedID Browser Data Exfiltration Files
    description: Detects the creation of 'passff.tar' and 'cookie.tar' files on disk, which is a known technique used by IcedID to stage stolen browser data for exfiltration.
    platform: sigma
    severity: medium
    tactics:
      - collection
    techniques:
      - T1560.001
    data_sources:
      - file_event
      - windows
rules_count: 1
action_plan:
  priority: elevated
  owners:
    - SOC
    - Detection Engineering
  immediate_actions:
    - action: Deploy Sigma rule to detect 'passff.tar' and 'cookie.tar' creation events.
      owner: Detection Engineering
      due: 48h
      evidence: Source analytic documentation.
  hunt_leads:
    - lead: Identify presence of 'passff.tar' or 'cookie.tar' on endpoints.
      technique_id: T1560.001
      data_needed:
        - Sysmon Event ID 11 (FileCreate)
        - EDR File Write events
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Source states these filenames are indicative of IcedID exfiltration.
---

## Overview

IcedID malware uses specific filenames to archive and stage stolen browser data for exfiltration. The creation of files named 'passff.tar' and 'cookie.tar' on an endpoint is indicative of compromised browser information, including history and cookies. This activity suggests the malware has reached a collection stage, posing a significant risk of data exposure or account takeover.

## Impact

If the creation of these files is confirmed malicious, attackers have successfully collected sensitive user browser information. This can facilitate further exploitation, persistent access, or additional credential theft through session hijacking.

## Recommendation

Detection teams should hunt for the creation of 'passff.tar' and 'cookie.tar' files using endpoint file activity telemetry. If such files are identified, the impacted host should be isolated immediately, and browser session cookies should be invalidated. Review account activity for signs of unauthorized access following the file creation timestamp.
