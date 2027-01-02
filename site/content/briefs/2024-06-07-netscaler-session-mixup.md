---
brief_id: brief-2024-06-07-netscaler-session-mixup
event_id: brief-2024-06-07-netscaler-session-mixup
revision: 4
activity_at: "2027-01-02T07:51:17Z"
revision_history:
  - revision: 2
    at: "2027-01-02T07:07:05Z"
    checksum: sha256:b0e2e2a033bf61af902cde9a5c26f559ce41435187ee2f9d84c09d7110b83e7a
    summary: added coverage for NetScaler ADC (< 14.1-72.61) +5 products
    changed_fields:
      - action_plan
      - affected_products
      - affected_vendors
      - content
      - cpes
      - cves
      - exploitation_evidence
      - has_poc
      - iocs
      - lastmod
      - poc_references
      - priority
      - priority_score
      - priority_signals
      - qa_status
      - references
      - source_assessment
      - summary
      - tags
      - title
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-WATCHTOWRLABS-WATCHTOWR-VS-NETSCALER-CVE-2026-8451&utm_source=rss&utm_medium=rss
  - revision: 3
    at: "2027-01-02T07:51:17Z"
    checksum: sha256:656535920e6a34cb6536e472c25714d835a4a1e7f75496585d53c49960cb7e2b
    summary: exploited:true; KEV CVE-2026-3055
    changed_fields:
      - cves
      - exploitation_evidence
      - lastmod
      - updates
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - revision: 4
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:28c9ad96fef6be3060edc083229e385dbb018fa261224196d99d17f3c882c52f
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Citrix NetScaler ADC and Gateway: Insufficient input validation memory overread vulnerability (CVE-2026-8451)'
slug: 2024-06-07-netscaler-session-mixup
description: A publicly available proof-of-concept and detection artifact generator targets CVE-2026-8451, an insufficient input validation vulnerability leading to memory overread in Citrix NetScaler ADC and NetScaler Gateway when configured as a SAML IDP.
date: "2024-06-07T10:00:00Z"
lastmod: "2027-01-02T07:50:27Z"
type: threat
types:
  - threat
severities:
  - high
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-03-30T00:00:00Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Checked against supplied primary CVE record and researcher disclosure text.
cpes:
  - cpe:2.3:a:citrix:netscaler_application_delivery_controller:*:*:*:*:-:*:*:*
  - cpe:2.3:a:citrix:netscaler_application_delivery_controller:*:*:*:*:fips:*:*:*
  - cpe:2.3:a:citrix:netscaler_application_delivery_controller:*:*:*:*:ndcpp:*:*:*
  - cpe:2.3:a:citrix:netscaler_application_delivery_controller:14.1-66.68:*:*:*:fips:*:*:*
  - cpe:2.3:a:citrix:netscaler_gateway:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-WATCHTOWRLABS-WATCHTOWR-VS-NETSCALER-CVE-2026-8451&utm_source=rss&utm_medium=rss
tags:
  - netscaler
  - citrix
  - session-hijacking
  - vulnerability
  - memory-overread
  - cve-2026-8451
  - saml
vendors:
  - Citrix
products:
  - ADC (NetScaler)
  - Citrix NetScaler Application Delivery Controller (ADC)
  - Citrix NetScaler Gateway
  - NetScaler ADC
  - NetScaler ADC (13.1 < 13.1-63.18)
  - NetScaler ADC (14.1 < 14.1-72.61)
  - NetScaler ADC (configured as SAML IDP)
  - NetScaler ADC 13.1 < 13.1-63.18
  - NetScaler ADC 13.1-FIPS < 13.1.37.272
  - NetScaler ADC 13.1-NDcPP < 13.1.37.272
  - NetScaler ADC 14.1-FIPS < 14.1-72.61 FIPS
  - NetScaler ADC < 14.1-72.61
  - NetScaler ADC FIPS
  - NetScaler ADC FIPS (< 14.1-72.61 FIPS)
  - NetScaler ADC FIPS and NDcPP
  - NetScaler Gateway
  - NetScaler Gateway (13.1 < 13.1-63.18)
  - NetScaler Gateway (14.1 < 14.1-72.61)
  - NetScaler Gateway (configured as SAML IDP)
  - NetScaler Gateway 13.1 < 13.1-63.18
  - NetScaler Gateway < 14.1-72.61
product_versions:
  - product: Citrix NetScaler Application Delivery Controller (ADC)
    range: < 13.1-63.18
  - product: Citrix NetScaler Application Delivery Controller (ADC)
    range: < 14.1-72.61
  - product: Citrix NetScaler Gateway
    range: < 13.1-63.18
  - product: Citrix NetScaler Gateway
    range: < 14.1-72.61
  - product: NetScaler ADC
    range: < 13.1-63.18
  - product: NetScaler ADC
    range: < 14.1-72.61
  - product: NetScaler ADC FIPS
    range: < 14.1-72.61
  - product: NetScaler ADC FIPS and NDcPP
    range: < 13.1-37.272
  - product: NetScaler Gateway
    range: < 13.1-63.18
  - product: NetScaler Gateway
    range: < 14.1-72.61
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
cves:
  - id: CVE-2026-3055
    cvss: 9.8
    epss: 0.87002
    kev: true
    kev_status: "true"
  - id: CVE-2026-4368
    epss: 0.03451
    kev_status: "false"
  - id: CVE-2026-8451
    cvss: 7.5
    epss: 0.1424
    kev_status: "false"
  - id: CVE-2026-10816
    cvss: 7.5
    epss: 0.00415
    kev_status: unknown
references:
  - https://www.reddit.com/r/blueteamsec/comments/1s26oq2/vulnerabilities_have_been_discovered_in_netscaler/
  - https://support.citrix.com/support-home/kbsearch/article?articleNumber=CTX696300&amp;articleURL=NetScaler_ADC_and_NetScaler_Gateway_Security_Bulletin_for_CVE_2026_3055_and_CVE_2026_4368
  - https://sploitus.com/exploit?id=MSF:AUXILIARY-SCANNER-HTTP-CITRIX_NETSCALER_CVE_2026_3055-&utm_source=rss&utm_medium=rss
  - https://thehackernews.com/2026/07/citrix-patches-six-netscaler-flaws.html
  - https://www.securityweek.com/new-citrixbleed-vulnerability-exploited-immediately-after-public-disclosure/
  - https://cyber.gc.ca/en/alerts-advisories/al26-016-vulnerability-impacting-citrix-netscaler-cve-2026-8451
  - https://www.darkreading.com/vulnerabilities-threats/citrixbleed-ing-again-netscaler-vulnerability-under-attack
  - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-WATCHTOWRLABS-WATCHTOWR-VS-NETSCALER-CVE-2026-8451&utm_source=rss&utm_medium=rss
  - https://cveawg.mitre.org/api/cve/CVE-2026-8451
  - https://labs.watchtowr.com/
  - https://x.com/watchtowrcyber
iocs:
  - type: ip
    value: 146.70.139.154
ioc_counts:
  ip: 1
rules:
  - title: NetScaler Unusual Authentication Source IP
    description: Detects authentication attempts from previously unseen source IPs to NetScaler ADC/Gateway
    platform: sigma
    severity: medium
    tactics:
      - initial_access
    techniques:
      - T1078
    data_sources:
      - network_connection
      - netscaler
  - title: NetScaler Failed Login Followed by Successful Login from Different IP
    description: Detects failed login attempts followed by successful logins from a different IP address, potentially indicating session hijacking
    platform: sigma
    severity: high
    tactics:
      - initial_access
    techniques:
      - T1078
    data_sources:
      - authentication
      - netscaler
rules_count: 2
action_plan:
  priority: immediate_escalation
  owners:
    - SOC
    - IT Operations
  immediate_actions:
    - action: Inventory all NetScaler ADC and NetScaler Gateway instances and verify SAML IDP configuration status.
      owner: IT Operations
      due: 24h
      evidence: CVE-2026-8451 description states the vulnerability requires NetScaler ADC or NetScaler Gateway to be configured as a SAML IDP.
    - action: Upgrade NetScaler ADC and Gateway 14.1 to 14.1-72.61 or later, 13.1 to 13.1-63.18 or later, NetScaler ADC FIPS to 14.1-72.61 FIPS or later, and NetScaler ADC FIPS and NDcPP to 13.1-37.272 or later.
      owner: IT Operations
      due: 48h
      evidence: Vendor-supplied affected versions and remediation guidelines for CVE-2026-8451.
  mitigation_plan:
    - priority: immediate
      action: Upgrade NetScaler ADC and Gateway 14.1 to 14.1-72.61 or later
      owner: IT Operations
      addresses: CVE-2026-8451
      evidence: NetScaler ADC and NetScaler Gateway 14.1 BEFORE 14.1-72.61
    - priority: immediate
      action: Upgrade NetScaler ADC and Gateway 13.1 to 13.1-63.18 or later
      owner: IT Operations
      addresses: CVE-2026-8451
      evidence: NetScaler ADC and NetScaler Gateway 13.1 BEFORE 13.1-63.18
    - priority: immediate
      action: Upgrade NetScaler ADC FIPS to 14.1-72.61 FIPS or later
      owner: IT Operations
      addresses: CVE-2026-8451
      evidence: NetScaler ADC FIPS BEFORE 14.1-72.61 FIPS
    - priority: immediate
      action: Upgrade NetScaler ADC FIPS and NDcPP to 13.1-37.272 or later
      owner: IT Operations
      addresses: CVE-2026-8451
      evidence: NetScaler ADC FIPS and NDcPP BEFORE 13.1-37.272
  gaps:
    - Lack of specific network signature or logging telemetry for memory overread attempts.
updates:
  - at: "2026-07-02T15:09:05Z"
    level: L1
    summary: new IOCs
    sources:
      - securityweek
  - at: "2026-07-02T19:26:39Z"
    level: L2
    summary: added CVE-2026-10816 +3
    sources:
      - cccs
  - at: "2026-07-06T21:34:49Z"
    level: L2
    summary: poc_available
    sources:
      - dark-reading
  - at: "2027-01-02T07:06:05Z"
    level: L1
    summary: added coverage for NetScaler ADC (< 14.1-72.61) +5 products
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=KITPLOIT:TOOLS-GITHUB-WATCHTOWRLABS-WATCHTOWR-VS-NETSCALER-CVE-2026-8451&utm_source=rss&utm_medium=rss
  - at: "2027-01-02T07:50:27Z"
    level: L3
    summary: exploited:true; KEV CVE-2026-3055
    sources:
      - cisa-kev
    source_urls:
      - https://www.cisa.gov/known-exploited-vulnerabilities-catalog
---

## Overview

A proof-of-concept tool has been published on Sploitus and GitHub by watchTowr Labs for CVE-2026-8451, which is an insufficient input validation vulnerability in Citrix NetScaler ADC and NetScaler Gateway. The flaw leads to a memory overread when the affected appliance is configured as a SAML IDP. The CVSS v4.0 base score is 8.8 with a vector of CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:H/SC:N/SI:N/SA:N. Affected versions include NetScaler ADC and Gateway 14.1 before 14.1-72.61, 13.1 before 13.1-63.18, NetScaler ADC FIPS before 14.1-72.61 FIPS, and NetScaler ADC FIPS and NDcPP before 13.1-37.272.

## Impact

Exploitation of CVE-2026-8451 leads to a memory overread on vulnerable NetScaler ADC and Gateway appliances configured as a SAML IDP, potentially exposing sensitive memory contents.

## Recommendation

- Audit all NetScaler ADC and NetScaler Gateway deployments to identify instances configured with SAML IDP.
- Upgrade NetScaler ADC and Gateway 14.1 to version 14.1-72.61 or later.
- Upgrade NetScaler ADC and Gateway 13.1 to version 13.1-63.18 or later.
- Upgrade NetScaler ADC FIPS to version 14.1-72.61 FIPS or later.
- Upgrade NetScaler ADC FIPS and NDcPP to version 13.1-37.272 or later.
