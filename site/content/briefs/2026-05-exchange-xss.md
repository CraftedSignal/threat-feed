---
brief_id: brief-2026-05-14-exchange-xss
event_id: brief-2026-05-14-exchange-xss
revision: 4
activity_at: "2026-11-19T22:16:42Z"
revision_history:
  - revision: 2
    at: "2026-11-19T22:16:42Z"
    checksum: sha256:47f1e60be7c00b79a4d533b2063bdc274f674578f45d1e7415510605bab2152c
    summary: exploited:true; KEV CVE-2026-42897
    changed_fields:
      - cpes
      - cves
      - exploitation_evidence
      - iocs
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - ttps
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:2ba3106306183cb744275bd352f576aaf7a4132607f7463e2cd2ff53d73ccd9a
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 4
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:4eacdb809c80d43e748649e8b015b3d4a3c3de440a03da466f9d7b514d288a0d
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: CVE-2026-42897 Microsoft Exchange Server Cross-Site Scripting Vulnerability
slug: 2026-05-exchange-xss
description: CVE-2026-42897 is a cross-site scripting (XSS) vulnerability in Microsoft Exchange Server that allows an attacker to perform spoofing attacks by injecting malicious scripts into web pages.
date: "2026-05-14T17:03:19Z"
lastmod: "2026-11-19T22:16:04Z"
type: threat
types:
  - threat
severities:
  - medium
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-05-15T00:00:00Z"
  confidence: high
cpes:
  - cpe:2.3:a:microsoft:exchange_server:2016:-:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_10:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_11:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_12:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_13:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_14:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_15:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_16:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_17:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_18:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_19:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_1:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_20:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_21:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_22:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_23:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_2:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_3:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_4:*:*:*:*:*:*
  - cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_5:*:*:*:*:*:*
has_poc: true
tags:
  - xss
  - spoofing
  - exchange
vendors:
  - Microsoft
  - Zimbra
products:
  - Exchange Server
  - Exchange Server 2016
  - Exchange Server 2019
  - Exchange Server Subscription Edition (SE)
  - Microsoft Outlook Web Access
  - Outlook Web Access
  - Outlook Webmail
  - Zimbra Collaboration Suite
product_versions:
  - product: Microsoft Outlook Web Access
    range: <= 2026-05
affected_os:
  - Windows
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1189
    technique_name: Drive-by Compromise
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1553
    technique_name: Subvert Trust Controls
    subtechnique_id: T1553.002
    subtechnique_name: Code Signing
cves:
  - id: CVE-2026-42897
    cvss: 8.1
    epss: 0.8154
    kev: true
    kev_status: "true"
references:
  - https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-42897
  - https://nvd.nist.gov/vuln/detail/CVE-2026-42897
  - https://www.bleepingcomputer.com/news/microsoft/microsoft-warns-of-exchange-zero-day-flaw-exploited-in-attacks/
  - https://www.jpcert.or.jp/english/at/2026/at260017.html
  - https://therecord.media/russia-hackers-outlook-webmail-malware
iocs:
  - type: url
    value: https://msrc.microsoft.com/update-guide/en-US/releaseNote/2026-Jun
  - type: url
    value: https://msrc.microsoft.com/update-guide/en-US/vulnerability/CVE-2026-42897
  - type: url
    value: https://www.catalog.update.microsoft.com/
  - type: url
    value: https://support.microsoft.com/en-us/help/12373/windows-update-faq
  - type: url
    value: https://msrc.microsoft.com/update-guide/
  - type: email
    value: ew-info@jpcert.or.jp
  - type: url
    value: https://www.jpcert.or.jp/english/
  - type: url
    value: https://therecord.media/russia-hackers-outlook-webmail-malware
ioc_counts:
  email: 1
  url: 7
rules:
  - title: Detects CVE-2026-42897 Exploitation — Suspicious URI Containing Script Tags
    description: Detects CVE-2026-42897 exploitation — HTTP requests to Exchange Server with suspicious script tags in the URI indicating potential XSS attempts.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
      - initial_access
    techniques:
      - T1189
      - T1553.002
    data_sources:
      - webserver
  - title: Detects CVE-2026-42897 Exploitation — Suspicious POST data Containing Script Tags
    description: Detects CVE-2026-42897 exploitation — HTTP POST requests to Exchange Server with suspicious script tags in the POST data, indicating potential XSS attempts.
    platform: sigma
    severity: medium
    tactics:
      - defense_evasion
      - initial_access
    techniques:
      - T1189
      - T1553.002
    data_sources:
      - webserver
rules_count: 2
updates:
  - at: "2026-05-15T09:43:21Z"
    level: L2
    summary: poc_available
    sources:
      - bleepingcomputer
  - at: "2026-06-14T08:46:39Z"
    level: L1
    summary: OS windows
    sources:
      - jpcert
  - at: "2026-07-29T15:03:22Z"
    level: L1
    summary: new product
    sources:
      - therecord
    source_urls:
      - https://therecord.media/russia-hackers-outlook-webmail-malware
  - at: "2026-08-05T09:12:18Z"
    level: L1
    summary: new IOCs
    sources:
      - risky-biz
    source_urls:
      - https://therecord.media/russia-hackers-outlook-webmail-malware
  - at: "2026-11-19T22:16:04Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-42897
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

CVE-2026-42897 is a cross-site scripting (XSS) vulnerability affecting Microsoft Exchange Server. This vulnerability stems from improper neutralization of input during web page generation. An attacker can exploit this flaw to inject malicious scripts into web pages served by the Exchange Server, potentially leading to spoofing attacks against users. Successful exploitation could allow an attacker to impersonate legitimate users, steal sensitive information, or perform unauthorized actions on behalf of a user. This vulnerability requires prompt attention from security teams to prevent potential damage and maintain the integrity of Exchange Server environments.

## Attack Chain

1. Attacker identifies a vulnerable endpoint within Microsoft Exchange Server susceptible to XSS.
2. Attacker crafts a malicious script designed to perform a spoofing attack.
3. Attacker injects the malicious script into a web page served by the Exchange Server, potentially via a crafted URL or form input.
4. A legitimate user accesses the compromised web page.
5. The user's browser executes the injected script.
6. The script modifies the content of the web page to spoof a trusted interface or request user credentials.
7. The user, believing the spoofed content is legitimate, interacts with the malicious script, potentially providing sensitive information.
8. The attacker captures the user's credentials or other sensitive data.

## Impact

Successful exploitation of CVE-2026-42897 can result in unauthorized access to sensitive information, impersonation of legitimate users, and potential compromise of the Exchange Server environment. The spoofing attacks can mislead users into divulging credentials or performing actions that benefit the attacker. Given the widespread use of Microsoft Exchange Server, a successful attack could affect numerous organizations and individuals, leading to significant data breaches and financial losses.

## Recommendation

*   Deploy the Sigma rule provided below to detect potential exploitation attempts of CVE-2026-42897 by monitoring for suspicious script injections in HTTP requests to Exchange Server.
*   Ensure Microsoft Exchange Server is updated with the latest security patches to address CVE-2026-42897.
*   Implement input validation and output encoding mechanisms to prevent XSS vulnerabilities in web applications.
