---
brief_id: brief-2026-12-12-cmlua-cmstplua-uac-bypass
event_id: brief-2026-12-12-cmlua-cmstplua-uac-bypass
revision: 1
activity_at: "2026-12-12T00:35:30Z"
title: CMLUA Or CMSTPLUA UAC Bypass
slug: 2026-12-cmlua-cmstplua-uac-bypass
description: This analytic detects the use of COM objects like CMLUA or CMSTPLUA to bypass User Account Control (UAC) by monitoring for specific DLL loads by non-standard processes.
date: "2026-12-12T00:35:30Z"
type: advisory
types:
  - advisory
severities:
  - informational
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
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1218
    technique_name: System Binary Proxy Execution
    subtechnique_id: T1218.003
    subtechnique_name: CMSTP
    evidence: The following analytic detects the use of COM objects like CMLUA or CMSTPLUA to bypass User Account Control (UAC).
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/cmlua_or_cmstplua_uac_bypass.yml
  - https://attack.mitre.org/techniques/T1218/003/
rules:
  - title: CMLUA Or CMSTPLUA UAC Bypass
    description: Detects the loading of CMLUA.dll, CMSTPLUA.dll, or CMLUAUTIL.dll by processes not typically associated with these libraries.
    platform: sigma
    severity: informational
    data_sources:
      - image_load
      - windows
rules_count: 1
---

## Overview
The analytic detects the use of COM objects like CMLUA or CMSTPLUA to bypass User Account Control (UAC). It leverages Sysmon EventCode 7 to identify the loading of specific DLLs (CMLUA.dll, CMSTPLUA.dll, CMLUAUTIL.dll) by processes not typically associated with these libraries. 

## Attack Chain
This detection triggers when processes other than CMSTP.exe or CMMGR32.exe load CMLUA.dll, CMSTPLUA.dll, or CMLUAUTIL.dll, excluding paths located within Windows or Program Files directories.

## Impact
If confirmed malicious, this could allow attackers to execute code with administrative rights, leading to potential system compromise and further malicious activities.

## Recommendation
To implement this search, ingest logs with process name and imageloaded executions. If using Sysmon, version 6.0.4 of the Sysmon TA or later is required. Filter as needed for legitimate windows applications that are not on the list loading these DLLs.
