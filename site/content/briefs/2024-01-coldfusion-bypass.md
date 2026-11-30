---
brief_id: brief-2024-01-23-coldfusion-bypass
event_id: brief-2024-01-23-coldfusion-bypass
revision: 1
activity_at: "2024-01-23T12:00:00Z"
title: Adobe ColdFusion Access Control Bypass Attempt
slug: 2024-01-coldfusion-bypass
description: The following brief describes exploitation attempts targeting Adobe ColdFusion vulnerabilities CVE-2023-29298 and CVE-2023-26360, potentially leading to unauthorized access and further exploitation.
date: "2024-01-23T12:00:00Z"
lastmod: "2026-11-30T21:04:07Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2024-01-23T12:00:00Z"
  confidence: high
cpes:
  - cpe:2.3:a:adobe:coldfusion:2018:-:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2018:update10:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2018:update11:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2018:update12:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2018:update13:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2018:update14:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2018:update15:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2018:update1:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2018:update2:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2018:update3:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2018:update4:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2018:update5:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2018:update6:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2018:update7:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2021:-:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2021:update1:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2021:update2:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2021:update3:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2021:update4:*:*:*:*:*:*
  - cpe:2.3:a:adobe:coldfusion:2021:update5:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-H3RM1TR3B0RN-CVE-2023-26360-RCE&utm_source=rss&utm_medium=rss
tags:
  - cve-2023-29298
  - cve-2023-26360
  - coldfusion
  - access-control-bypass
vendors:
  - Adobe
products:
  - ColdFusion
affected_os:
  - Windows Server 2019
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
cve_verification:
  CVE-2023-26360:
    status: verified
    source: nvd
    checked_at: 2026-11-30T21:04:06.37167638Z
  CVE-2023-29298:
    status: verified
    source: nvd
    checked_at: 2026-11-30T21:04:06.961051458Z
cves:
  - id: CVE-2023-26360
    cvss: 8.6
    epss: 0.97679
    kev: true
    kev_status: "true"
  - id: CVE-2023-29298
    kev_status: unknown
references:
  - https://www.rapid7.com/blog/post/2023/07/11/cve-2023-29298-adobe-coldfusion-access-control-bypass/
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-H3RM1TR3B0RN-CVE-2023-26360-RCE&utm_source=rss&utm_medium=rss
rules:
  - title: Adobe ColdFusion Access Control Bypass Attempt
    description: Detects potential exploitation attempts against Adobe ColdFusion vulnerabilities CVE-2023-29298 and CVE-2023-26360 by monitoring HTTP requests to specific ColdFusion Administrator endpoints with an unexpected additional forward slash.
    platform: sigma
    severity: high
    tactics:
      - initial_access
    techniques:
      - T1190
    data_sources:
      - webserver
      - linux
  - title: Adobe ColdFusion Admin API Access
    description: Detects access to ColdFusion Admin API endpoints which may indicate malicious activity.
    platform: sigma
    severity: medium
    tactics:
      - initial_access
    techniques:
      - T1190
    data_sources:
      - webserver
      - linux
rules_count: 2
updates:
  - at: "2026-11-30T21:04:07Z"
    level: L3
    summary: exploited:true; poc_available; KEV CVE-2023-26360; added CVE-2023-26360; OS windows server 2019
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-H3RM1TR3B0RN-CVE-2023-26360-RCE&utm_source=rss&utm_medium=rss
---

## Overview

This threat brief addresses exploitation attempts targeting Adobe ColdFusion vulnerabilities CVE-2023-29298 and CVE-2023-26360. These vulnerabilities allow for access control bypass, potentially granting unauthorized access to sensitive ColdFusion Administrator endpoints. The attacks are detected by monitoring HTTP requests to specific ColdFusion administrative interfaces, looking for anomalies like unexpected forward slashes in the URL. Successful exploitation of these vulnerabilities can lead to significant security breaches, including data theft, brute-force attacks, and further compromise of the system. Defenders should prioritize detecting and preventing these attacks to safeguard their ColdFusion environments.

## Attack Chain

1.  Attacker identifies a vulnerable Adobe ColdFusion server.
2.  The attacker sends a specially crafted HTTP GET request to a ColdFusion Administrator endpoint (e.g., `/CFIDE/administrator/`) containing an unexpected additional forward slash, attempting to bypass access controls as described in CVE-2023-29298 and CVE-2023-26360.
3.  The vulnerable ColdFusion server incorrectly processes the request due to the access control bypass.
4.  The attacker gains unauthorized access to the ColdFusion Administrator interface without proper authentication.
5.  The attacker uses the compromised administrator access to browse sensitive configuration files or data.
6.  The attacker may upload malicious code or create new administrator accounts to establish persistence.
7.  The attacker leverages the compromised server to perform data exfiltration or launch further attacks on internal systems.
8.  The attacker establishes a command and control channel for continued access and exploitation.

## Impact

Successful exploitation of CVE-2023-29298 and CVE-2023-26360 can have severe consequences. An attacker gaining unauthorized access to the ColdFusion Administrator interface can steal sensitive data, modify server configurations, deploy malicious code, or use the compromised server as a launchpad for further attacks within the network. The impact could range from data breaches and service disruptions to complete system compromise.

## Recommendation

*   Deploy the Sigma rule `Adobe ColdFusion Access Control Bypass Attempt` to detect suspicious requests to ColdFusion Administrator endpoints (log source: webserver).
*   Investigate and patch vulnerable Adobe ColdFusion servers to address CVE-2023-29298 and CVE-2023-26360 immediately.
*   Monitor web server logs for unusual HTTP requests to `/CFIDE/administrator/`, `/CFIDE/adminapi/`, and other administrative paths.
*   Implement network segmentation to limit the impact of a potential compromise.
*   Review and restrict access to ColdFusion Administrator interfaces based on the principle of least privilege.
