---
brief_id: brief-2026-11-30-certutil-download
event_id: brief-2026-11-30-certutil-download
revision: 1
activity_at: "2026-11-30T18:13:42Z"
title: 'Microsoft Windows: Abuse of Certutil for Remote File Downloads'
slug: 2026-11-certutil-download
description: The detection monitors for the abuse of the legitimate Windows utility 'certutil.exe' to perform unauthorized remote file downloads using specific command-line arguments.
date: "2026-11-30T18:13:42Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: likely
qa_status:
  verdict: pass
tags:
  - lolbin
  - endpoint
  - windows
vendors:
  - Microsoft
products:
  - Windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0011
    tactic_name: Command and Control
    technique_id: T1105
    technique_name: Ingress Tool Transfer
    evidence: This technique is categorized under Ingress Tool Transfer and is frequently observed in various cyber campaigns for deploying malicious binaries.
    confidence_band: high
references:
  - https://github.com/splunk/security_content/blob/main/detections/endpoint/windows_file_download_via_certutil.yml
rules:
  - title: Detect Certutil File Downloads
    description: Detects the use of certutil.exe to download files using the -URL, -urlcache or -verifyctl arguments.
    platform: sigma
    severity: medium
    tactics:
      - command_and_control
    techniques:
      - T1105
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
    - action: Deploy the Sigma rule to monitor certutil command-line arguments
      owner: Detection Engineering
      due: 48h
      evidence: Certutil.exe is a known LOLBin frequently abused for file downloads
  hunt_leads:
    - lead: Search historical process logs for instances of certutil.exe with -URL, -urlcache, or -verifyctl flags
      technique_id: T1105
      data_needed:
        - Process creation events containing command-line arguments
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: The detection identifies the abuse of the legitimate Windows binary 'certutil.exe' to perform unauthorized file downloads.
---

## Overview

CertUtil.exe is a legitimate Windows binary used for managing certificates, but it is frequently abused by attackers as a LOLBin (Living Off the Land Binary) to download and execute malicious payloads. This detection identifies command-line execution patterns using the -URL, -urlcache, or -verifyctl arguments, which are key indicators of unauthorized file retrieval.

## Impact

If successful, an attacker can download and execute arbitrary files on a compromised host, potentially leading to code execution, data exfiltration, or further system compromise.

## Recommendation

Deploy the provided detection rule to monitor for suspicious command-line usage of certutil.exe. Tuning should focus on parent-child process relationships to differentiate between legitimate administrative certificate management and unauthorized activity.
