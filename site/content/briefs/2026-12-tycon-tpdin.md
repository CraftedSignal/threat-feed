---
brief_id: brief-2026-12-17-tycon-tpdin
event_id: brief-2026-12-17-tycon-tpdin
revision: 2
activity_at: "2026-12-18T07:40:02Z"
revision_history:
  - revision: 2
    at: "2026-12-18T07:40:02Z"
    checksum: sha256:e5f71808d2beedb828c3979a167c8d41931cd53d0cc46b8346624e3c397187c1
    summary: poc_available
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - has_poc
      - lastmod
      - poc_references
      - references
      - updates
    source_urls:
      - https://sploitus.com/exploit?id=CVE-2026-149932&utm_source=rss&utm_medium=rss
title: 'Tycon Systems TPDIN-SC48-20: Multiple Vulnerabilities'
slug: 2026-12-tycon-tpdin
description: Multiple vulnerabilities in Tycon Systems TPDIN-SC48-20 V3 switch board firmware prior to 3.2.0 allow unauthorized administrative access, device manipulation, and potential information disclosure.
date: "2026-12-17T18:31:58Z"
lastmod: "2026-12-18T07:35:14Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: not_observed
source_assessment:
  reliability: A
  credibility: "2"
  rating: A2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:tycon_systems:tpdin_sc48_20_v3_switch_board:*:*:*:*:*:*:*:*
has_poc: true
poc_references:
  - https://sploitus.com/exploit?id=CVE-2026-149932&utm_source=rss&utm_medium=rss
vendors:
  - Tycon Systems
products:
  - TPDIN-SC48-20 V3 switch board
cve_verification:
  CVE-2026-149932:
    status: verified
    source: nvd
    checked_at: 2026-12-18T07:35:11.147055301Z
  CVE-2026-149933:
    status: verified
    source: nvd
    checked_at: 2026-12-18T07:35:12.366983734Z
  CVE-2026-149934:
    status: verified
    source: nvd
    checked_at: 2026-12-18T07:35:13.401457879Z
  CVE-2026-149935:
    status: verified
    source: nvd
    checked_at: 2026-12-18T07:35:13.617787106Z
  CVE-2026-149936:
    status: verified
    source: nvd
    checked_at: 2026-12-18T07:35:13.843229192Z
  CVE-2026-149937:
    status: verified
    source: nvd
    checked_at: 2026-12-18T07:35:14.600910932Z
cves:
  - id: CVE-2026-149932
    cvss: 10
    kev_status: "false"
  - id: CVE-2026-149933
    cvss: 10
    kev_status: "false"
  - id: CVE-2026-149934
    cvss: 10
    kev_status: "false"
  - id: CVE-2026-149935
    cvss: 9.3
    kev_status: "false"
  - id: CVE-2026-149936
    cvss: 9.1
    kev_status: "false"
  - id: CVE-2026-149937
    cvss: 6.8
    kev_status: "false"
references:
  - https://www.cisa.gov/news-events/ics-advisories/icsa-26-351-09
  - https://sploitus.com/exploit?id=CVE-2026-149932&utm_source=rss&utm_medium=rss
updates:
  - at: "2026-12-18T07:35:14Z"
    level: L2
    summary: poc_available
    sources:
      - sploitus
    source_urls:
      - https://sploitus.com/exploit?id=CVE-2026-149932&utm_source=rss&utm_medium=rss
---

## Overview
Tycon Systems has addressed multiple vulnerabilities in the TPDIN-SC48-20 V3 switch board firmware versions prior to 3.2.0. These issues include missing authentication, improper verification of firmware updates, hard-coded credentials, cross-site request forgery, and use of hard-coded cryptographic keys.

## Attack Chain
- CVE-2026-149932: Unauthenticated network access allows control of physical relays, resetting or restarting the device, and reading stored configuration data.
- CVE-2026-149933: An attacker able to reach the update function can install modified firmware that executes on boot.
- CVE-2026-149934: Use of hard-coded credentials for Telnet and SNMP allows authentication with known values.
- CVE-2026-149935: Cross-site request forgery enables unauthorized state-changing actions by an authenticated administrator's browser.
- CVE-2026-149936: Improper authentication allows unauthenticated write access to SNMP services.
- CVE-2026-149937: Hard-coded cryptographic keys allow potential interception of HTTPS traffic (affects firmware 3.0.8 through 3.1.1).

## Impact
Successful exploitation could allow an attacker to operate relays and port power without authorization, disclose stored credentials, or cause a denial-of-service condition. Unauthorized firmware installation poses a risk of persistent execution.

## Recommendation
- Upgrade to firmware 3.2.0 or later. 
- Units on 3.1.x must first install TPDIN-SC48-20-V3_OTA_v3.2.0T.hex (SHA-256 890f7997455cb03c442df6b34b37a587bd6ee800ce2a8584f0e478b16864dca8).
- Configure a unique administrator account after updating.
- Disable unused Telnet or SNMP services, or replace default passwords and community strings with unique values.
- Limit network exposure by isolating devices behind firewalls and VPNs.
