---
brief_id: brief-2026-05-14-cisco-sdwan-auth-bypass
event_id: brief-2026-05-14-cisco-sdwan-auth-bypass
revision: 3
activity_at: "2026-11-19T22:16:42Z"
revision_history:
  - revision: 2
    at: "2026-11-19T22:16:42Z"
    checksum: sha256:1c9d6da3a265ed43a364b87782892f10569a272a4e74975b5cdf6b83de2c7681
    summary: exploited:true; KEV CVE-2026-20182; KEV CVE-2026-20127
    changed_fields:
      - cpes
      - cves
      - exploitation_evidence
      - iocs
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 3
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:55118b1e917f43acfbb2892550fafbd97abb67c5f2b6658ee6872357bcb62e26
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Cisco Catalyst SD-WAN Controller Authentication Bypass Vulnerability
slug: 2026-05-cisco-sdwan-auth-bypass
description: A vulnerability in the peering authentication of Cisco Catalyst SD-WAN Controller and Manager (CVE-2026-20182) could allow a remote, unauthenticated attacker to bypass authentication and obtain administrative privileges by sending crafted requests.
date: "2026-05-14T16:01:09Z"
lastmod: "2026-11-19T22:16:04Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-02-25T00:00:00Z"
  confidence: high
cpes:
  - cpe:2.3:a:cisco:catalyst_sd-wan_manager:*:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:catalyst_sd-wan_manager:20.12.6:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:catalyst_sd-wan_manager:20.12.7:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:sd-wan_vbond_orchestrator:*:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:sd-wan_vbond_orchestrator:20.12.6:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:sd-wan_vbond_orchestrator:20.12.7:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:sd-wan_vsmart_controller:*:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:sd-wan_vsmart_controller:20.12.6:*:*:*:*:*:*:*
  - cpe:2.3:a:cisco:sd-wan_vsmart_controller:20.12.7:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=19DF0883-7477-5954-BCA6-835BE977F67C&utm_source=rss&utm_medium=rss
tags:
  - authentication bypass
  - privilege escalation
  - cisco
  - sd-wan
vendors:
  - Cisco
products:
  - Catalyst SD-WAN
  - Catalyst SD-WAN Controller
  - Catalyst SD-WAN Manager
  - Cisco Catalyst SD-WAN Controller
  - Cisco Catalyst SD-WAN Manager
  - Cisco Catalyst SD-WAN Validator
  - Cisco Catalyst_Sd-Wan_Manager
product_versions:
  - product: Cisco Catalyst SD-WAN Controller
    range: < 20.12.6.1
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1548
    technique_name: Abuse Elevation Control Mechanism
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
cves:
  - id: CVE-2026-20182
    cvss: 10
    epss: 0.92337
    kev: true
    kev_status: "true"
  - id: CVE-2026-20127
    cvss: 10
    epss: 0.91947
    kev: true
    kev_status: "true"
references:
  - https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-rpa2-v69WY2SW
  - https://www.cisco.com/c/en/us/support/docs/routers/sd-wan/225842-remediate-catalyst-sd-wan-security.html
  - https://blog.talosintelligence.com/sd-wan-ongoing-exploitation/
  - https://www.cve.org/CVERecord?id=CVE-2026-20182
  - https://www.bleepingcomputer.com/news/security/cisco-warns-of-new-critical-sd-wan-flaw-exploited-in-zero-day-attacks/
  - https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-rpa-EHchtZk?vs_f=Cisco%20Security%20Advisory%26vs_cat=Security%20Intelligence%26vs_type=RSS%26vs_p=Cisco%20Catalyst%20SD-WAN%20Controller%20Authentication%20Bypass%20Vulnerability%26vs_k=1
  - https://sploitus.com/exploit?id=19DF0883-7477-5954-BCA6-835BE977F67C&utm_source=rss&utm_medium=rss
iocs:
  - type: ip
    value: 1.1.1.10
  - type: url
    value: https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-rpa-EHchtZk
  - type: ip
    value: 0.0.0.0
  - type: event
    value: Unexpected SSH public key acceptance for vmanage-admin over TCP port 830 (NETCONF)
  - type: event
    value: Mismatches in vdaemon_peer_ssl_snapshot_info
ioc_counts:
  event: 2
  ip: 2
  url: 1
rules:
  - title: Detect CVE-2026-20182 Exploitation Attempt - Crafted Peering Request
    description: Detects CVE-2026-20182 exploitation attempt - suspicious patterns indicative of crafted requests to bypass peering authentication in Cisco SD-WAN Controllers.
    platform: sigma
    severity: high
    tactics:
      - initial_access
      - privilege_escalation
    techniques:
      - T1190
      - T1555
    data_sources:
      - network_connection
      - cisco
  - title: Detect CVE-2026-20182 Exploitation - Unauthorized NETCONF Session
    description: Detects CVE-2026-20182 exploitation - monitoring for successful, but unauthorized, NETCONF sessions that could stem from an authentication bypass.
    platform: sigma
    severity: medium
    tactics:
      - credential_access
      - privilege_escalation
    techniques:
      - T1555
    data_sources:
      - network_connection
      - cisco
rules_count: 2
updates:
  - at: "2026-05-14T17:15:24Z"
    level: L2
    summary: added CVE-2026-20182
    sources:
      - cisa-kev
  - at: "2026-05-14T20:12:19Z"
    level: L1
    summary: new IOCs
    sources:
      - bleepingcomputer
  - at: "2026-06-16T17:46:06Z"
    level: L2
    summary: added CVE-2026-20127 +1
    sources:
      - cisco-psirt
  - at: "2026-07-12T05:01:15Z"
    level: L2
    summary: poc_available; cisco catalyst sd-wan controller version < 20.12.6.1
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=19DF0883-7477-5954-BCA6-835BE977F67C&utm_source=rss&utm_medium=rss
  - at: "2026-11-19T22:16:04Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-20182; KEV CVE-2026-20127
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

A critical vulnerability exists in the peering authentication mechanism of Cisco Catalyst SD-WAN Controller (formerly SD-WAN vSmart) and Cisco Catalyst SD-WAN Manager (formerly SD-WAN vManage). Disclosed in May 2026 as a follow-up to an earlier advisory in February 2026, this flaw allows an unauthenticated, remote attacker to bypass authentication and gain administrative privileges on affected systems. The vulnerability resides within the control connection handshaking process. Successful exploitation grants the attacker access to NETCONF, enabling them to manipulate network configurations within the SD-WAN fabric. This bypass is particularly concerning as it does not require valid credentials, posing a severe risk to the confidentiality, integrity, and availability of the SD-WAN infrastructure. The vulnerability is identified as CVE-2026-20182.

## Attack Chain

1. The attacker sends a crafted request to a vulnerable Cisco Catalyst SD-WAN Controller or Manager.
2. The crafted request exploits a flaw in the peering authentication mechanism during control connection handshaking.
3. The system incorrectly authenticates the attacker, bypassing normal authentication procedures.
4. The attacker gains access to the system as an internal, high-privileged, non-root user account.
5. The attacker leverages the compromised account to access NETCONF (Network Configuration Protocol).
6. Through NETCONF, the attacker manipulates the network configuration of the SD-WAN fabric.
7. The attacker modifies routing policies, access control lists, or other critical network settings.
8. The attacker disrupts network operations, intercepts traffic, or performs other malicious actions within the SD-WAN environment.

## Impact

Successful exploitation of this vulnerability (CVE-2026-20182) allows an unauthenticated attacker to gain full control over the SD-WAN fabric. This could lead to widespread network disruption, data breaches, and the potential for long-term compromise of sensitive data. Given the central role of SD-WAN in managing network traffic across geographically dispersed locations, a successful attack could have significant consequences for organizations relying on Cisco Catalyst SD-WAN solutions. The advisory recommends collecting admin-tech data before upgrading to preserve possible indicators of compromise, highlighting the potential for widespread exploitation.

## Recommendation

*   Immediately apply the software updates released by Cisco to address CVE-2026-20182 on all affected Cisco Catalyst SD-WAN Controller and Manager instances.
*   Prior to upgrading, follow Cisco's guidance to issue the `request admin-tech` command on all control components to collect potential indicators of compromise, as mentioned in the [Cisco Security Advisory](https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-sdwan-rpa2-v69WY2SW).
*   Monitor network traffic for suspicious activity indicative of unauthorized NETCONF access, which could be a sign of exploitation as described in the [Overview](#overview).
*   Deploy the Sigma rules provided below to detect potential exploitation attempts against Cisco Catalyst SD-WAN Controllers, focusing on crafted requests and unauthorized access.
