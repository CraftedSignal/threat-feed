---
brief_id: brief-2026-04-29-cpanel-auth-bypass
event_id: brief-2026-04-29-cpanel-auth-bypass
revision: 3
activity_at: "2026-12-23T22:39:27Z"
revision_history:
  - revision: 2
    at: "2026-12-23T22:39:27Z"
    checksum: sha256:21aeb39579bf48b8be57591f7384a2f73d269be11811e5380ac9dd51502e00ba
    summary: exploited:true; KEV CVE-2026-41940; KEV CVE-2026-48172
    changed_fields:
      - affected_products
      - affected_vendors
      - cpes
      - cves
      - exploitation_evidence
      - has_poc
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 3
    at: "2026-12-23T22:43:35Z"
    checksum: sha256:da0881c086891cee4c2c56f7b1f56873c9d1100b4cf710d87b205af2ce9a0b03
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: cPanel and WHM Authentication Bypass Vulnerability (CVE-2026-41940)
slug: 2026-04-cpanel-auth-bypass
description: An authentication bypass vulnerability in cPanel and WHM versions prior to 11.110.0.97, 11.118.0.63, 11.126.0.54, 11.132.0.29, 11.134.0.20, and 11.136.0.5 allows unauthenticated remote attackers to gain unauthorized access to the control panel.
date: "2026-04-29T16:16:25Z"
lastmod: "2026-12-23T22:38:27Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-04-30T00:00:00Z"
  confidence: high
cpes:
  - cpe:2.3:a:cpanel:cpanel:*:*:*:*:*:*:*:*
  - cpe:2.3:a:cpanel:whm:*:*:*:*:*:*:*:*
  - cpe:2.3:a:cpanel:wp_squared:*:*:*:*:*:wordpress:*:*
  - cpe:2.3:a:litespeedtech:litespeed_cpanel_plugin:*:*:*:*:*:*:*:*
  - cpe:2.3:a:litespeedtech:litespeed_whm_plugin:*:*:*:*:*:*:*:*
has_poc: true
tags:
  - cpanel
  - whm
  - authentication-bypass
  - CVE-2026-41940
  - webserver
vendors:
  - cPanel
  - LiteSpeed
  - LiteSpeed Technologies
  - WP Squared
products:
  - cPanel
  - cPanel & WHM
  - cPanel & WHM 11.110.0
  - cPanel & WHM 11.118.0
  - cPanel & WHM 11.126.0
  - cPanel & WHM 11.130.0
  - cPanel & WHM 11.132.0
  - cPanel & WHM 11.134.0
  - cPanel & WHM 11.136.0
  - cPanel & WHM 11.86.0
  - cPanel DNSOnly
  - cPanel Plugin
  - cPanel software
  - WebHost Manager (WHM)
  - WHM
  - WHM plugin
  - WP Squared
product_versions:
  - product: cPanel & WHM 11.110.0
    range: < 11.110.0.97
  - product: cPanel & WHM 11.118.0
    range: < 11.118.0.63
  - product: cPanel & WHM 11.126.0
    range: < 11.126.0.54
  - product: cPanel & WHM 11.130.0
    range: < 11.130.0.19
  - product: cPanel & WHM 11.132.0
    range: < 11.132.0.29
  - product: cPanel & WHM 11.134.0
    range: < 11.134.0.20
  - product: cPanel & WHM 11.136.0
    range: < 11.136.0.5
  - product: cPanel & WHM 11.86.0
    range: < 11.86.0.41
  - product: WP Squared
    range: < 136.1.7
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
cves:
  - id: CVE-2026-41940
    cvss: 9.8
    epss: 0.98861
    kev: true
    kev_status: "true"
  - id: CVE-2026-48172
    cvss: 9.8
    epss: 0.18211
    kev: true
    kev_status: "true"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-41940
  - https://docs.cpanel.net/release-notes/release-notes
  - https://docs.wpsquared.com/changelogs/versions/changelog/#13617
  - https://support.cpanel.net/hc/en-us/articles/40073787579671-cPanel-WHM-Security-Update-04-28-2026
  - https://www.namecheap.com/status-updates/ongoing-critical-security-vulnerability-in-cpanel-april-28-2026
  - https://www.vulncheck.com/advisories/cpanel-and-whm-authentication-bypass-via-login-flow
  - https://socprime.com/blog/cve-2026-41940-critical-cpanel-whm-authentication-bypass-exposes-hosting-servers-to-admin-takeover/
  - https://www.rapid7.com/blog/post/etr-cve-2026-41940-cpanel-whm-authentication-bypass
  - https://github.com/elastic/detection-rules/blob/main/rules/network/initial_access_potential_cpanel_whm_crlf_authentication_bypass.toml
  - https://thehackernews.com/2026/05/litespeed-cpanel-plugin-cve-2026-48172.html
  - https://ccb.belgium.be/advisories/warning-cve-2026-48172-critical-litespeed-cpanelwhm-plugin-flaw-being-actively-exploited
rules:
  - title: Detect Cpanel Authentication Bypass Access
    description: Detects potential exploitation attempts of the cPanel authentication bypass vulnerability (CVE-2026-41940) by monitoring access to the login page with unusual parameters or methods.
    platform: sigma
    severity: critical
    tactics:
      - cve-2026-41940
      - initial_access
    techniques:
      - T1190
      - T1586
    data_sources:
      - webserver
      - linux
  - title: Detect Cpanel Account Manipulation
    description: Detects creation, modification, or deletion of user accounts within cPanel, which may indicate post-exploitation activity.
    platform: sigma
    severity: high
    tactics:
      - persistence
      - privilege_escalation
    techniques:
      - T1098
    data_sources:
      - webserver
      - linux
rules_count: 2
updates:
  - at: "2026-05-07T07:34:18Z"
    level: L2
    summary: wp squared version < 136.1.7
    sources:
      - rapid7
  - at: "2026-05-18T12:09:10Z"
    level: L1
    summary: new product
    sources:
      - elastic
  - at: "2026-05-23T08:02:55Z"
    level: L2
    summary: added CVE-2026-48172
    sources:
      - the-hacker-news
  - at: "2026-05-26T20:42:01Z"
    level: L2
    summary: added CVE-2026-41940
    sources:
      - ccb-belgium
  - at: "2026-12-23T22:38:27Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-41940; KEV CVE-2026-48172
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

On April 28, 2026, a critical authentication bypass vulnerability (CVE-2026-41940) was disclosed affecting cPanel and WHM. This vulnerability impacts versions prior to 11.110.0.97, 11.118.0.63, 11.126.0.54, 11.132.0.29, 11.134.0.20, and 11.136.0.5. The vulnerability exists within the login flow, allowing unauthenticated remote attackers to bypass authentication and gain unauthorized access to the control panel. Successful exploitation grants attackers complete control over the affected cPanel and WHM instances, potentially leading to data theft, server compromise, and further malicious activities. This vulnerability poses a significant risk to web hosting providers and their customers.

## Attack Chain

1.  An unauthenticated attacker sends a crafted HTTP request to the cPanel/WHM login page, exploiting the authentication bypass vulnerability.
2.  The vulnerable cPanel/WHM version fails to properly validate the request, allowing the attacker to bypass the login process.
3.  The attacker gains unauthorized access to the cPanel/WHM interface.
4.  The attacker enumerates the server to identify valuable files, directories, and database configurations.
5.  The attacker leverages the compromised cPanel/WHM access to upload malicious scripts or binaries.
6.  The attacker executes uploaded payloads to establish persistent access, such as a web shell.
7.  The attacker uses the web shell to perform arbitrary commands on the server, including escalating privileges.
8.  The attacker exfiltrates sensitive data, defaces websites, or deploys ransomware.

## Impact

Successful exploitation of CVE-2026-41940 can lead to complete compromise of cPanel and WHM servers. This can result in data breaches, website defacement, and denial-of-service attacks. The vulnerability affects a wide range of cPanel and WHM installations, potentially impacting thousands of web hosting providers and their customers. The high CVSS score (9.8) reflects the severity of the risk and the ease with which it can be exploited.

## Recommendation

*   Immediately upgrade cPanel and WHM installations to versions 11.110.0.97, 11.118.0.63, 11.126.0.54, 11.132.0.29, 11.134.0.20, or 11.136.0.5, or later to patch CVE-2026-41940.
*   Monitor web server logs for unusual activity and unauthorized access attempts to the cPanel/WHM interface by deploying the Sigma rule `DetectCpanelAuthBypassAccess`.
*   Implement strict access control policies to limit access to cPanel/WHM administrative interfaces and monitor the user activity by deploying the Sigma rule `DetectCpanelAccountManipulation`.
