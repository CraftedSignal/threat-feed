---
brief_id: brief-2026-12-17-tycon-tpdin
event_id: brief-2026-12-17-tycon-tpdin
revision: 1
activity_at: "2026-12-17T18:31:58Z"
title: 'Tycon Systems TPDIN-SC48-20: Multiple Vulnerabilities'
slug: 2026-12-tycon-tpdin
description: Multiple vulnerabilities in Tycon Systems TPDIN-SC48-20 V3 switch board firmware prior to 3.2.0 allow unauthorized administrative access, device manipulation, and potential information disclosure.
date: "2026-12-17T18:31:58Z"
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
vendors:
  - Tycon Systems
products:
  - TPDIN-SC48-20 V3 switch board
cves:
  - id: CVE-2026-149932
    kev_status: "false"
  - id: CVE-2026-149933
    kev_status: "false"
  - id: CVE-2026-149934
    kev_status: "false"
  - id: CVE-2026-149935
    kev_status: "false"
  - id: CVE-2026-149936
    kev_status: "false"
  - id: CVE-2026-149937
    kev_status: "false"
references:
  - https://www.cisa.gov/news-events/ics-advisories/icsa-26-351-09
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
