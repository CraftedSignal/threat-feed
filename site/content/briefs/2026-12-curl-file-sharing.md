---
brief_id: brief-2026-12-07-curl-file-sharing
event_id: brief-2026-12-07-curl-file-sharing
revision: 1
activity_at: "2026-12-07T03:04:51Z"
title: Suspicious File Download From File Sharing Domain Via Curl.EXE
slug: 2026-12-curl-file-sharing
description: This detection rule identifies the use of curl.exe to download files from potentially suspicious file-sharing domains.
date: "2026-12-07T03:04:51Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:o:microsoft:windows:*:*:*:*:*:*:*:*
vendors:
  - Microsoft
products:
  - Windows
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1105
    technique_name: Ingress Tool Transfer
references:
  - https://github.com/SigmaHQ/sigma/blob/main/rules/windows/process_creation/proc_creation_win_curl_download_susp_file_sharing_domains.yml
  - https://labs.withsecure.com/publications/fin7-target-veeam-servers
  - https://github.com/WithSecureLabs/iocs/blob/344203de742bb7e68bd56618f66d34be95a9f9fc/FIN7VEEAM/iocs.csv
rules:
  - title: Suspicious File Download From File Sharing Domain Via Curl.EXE
    description: Detects potentially suspicious file download from file sharing domains using curl.exe
    platform: sigma
    severity: high
    data_sources:
      - process_creation
      - windows
rules_count: 1
---

## Overview

The detection rule identifies the use of the native Windows `curl.exe` binary to download files from a list of predefined file-sharing and content-hosting domains. Attackers may leverage these services to host and retrieve payloads.

## Attack Chain

The rule monitors for `curl.exe` process creation on Windows where the command line includes specific download flags (`-O`, `--remote-name`, or `--output`), a URL containing 'http', and a destination domain from a predefined list of file-sharing services, targeting files with common extensions (e.g., .ps1, .exe, .bat, .dll).

## Impact

Adversaries may use this technique to facilitate the retrieval of tools or payloads during the execution phase of an attack.

## Recommendation

Deploy the Sigma rule to monitor for suspicious process execution patterns involving `curl.exe`. Evaluate the results against established baselines for authorized activity.
