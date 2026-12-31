---
brief_id: brief-2026-12-31-ubiquiti-advisory-075
event_id: brief-2026-12-31-ubiquiti-advisory-075
revision: 2
activity_at: "2026-12-31T21:24:04Z"
revision_history:
  - revision: 2
    at: "2026-12-31T21:24:04Z"
    checksum: sha256:144b7e993b4827fdbfa890d08cc5f7d628d016befd8ad5673174a64bf61998f5
    summary: severity → critical; added CVE-2026-162357
    changed_fields:
      - action_plan
      - affected_products
      - affected_vendors
      - cves
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - severity
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-162357
title: 'Ubiquiti: Security Advisory Bulletin 075'
slug: 2026-12-ubiquiti-advisory-075
description: Ubiquiti has released security updates for multiple network and storage appliances to address vulnerabilities disclosed in Security Advisory Bulletin 075.
date: "2026-12-31T14:23:45Z"
lastmod: "2026-12-31T21:19:13Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Verified against vendor advisory and CCCS source.
tags:
  - product-news
vendors:
  - Ubiquiti
  - Ubiquiti Inc
products:
  - Cloud Gateways
  - Cloud Keys
  - Dream Machines
  - Dream Routers
  - Dream Wall
  - Enterprise Firewalls
  - Enterprise Network Attached Storage
  - Enterprise Network Video Recorders
  - Express
  - Express 7
  - Network Attached Storage
  - Network Video Recorders
  - UniFi OS Server
product_versions:
  - product: Cloud Gateways
    range: < 6.1.13
  - product: Cloud Keys
    range: < 6.1.13
  - product: Dream Machines
    range: < 6.1.13
  - product: Dream Routers
    range: < 6.1.13
  - product: Dream Wall
    range: < 6.1.13
  - product: Enterprise Firewalls
    range: < 6.1.13
  - product: Enterprise Network Attached Storage
    range: < 6.1.13
  - product: Enterprise Network Video Recorders
    range: < 6.1.13
  - product: Express
    range: < 4.0.28
  - product: Express 7
    range: < 5.2.18
  - product: Network Attached Storage
    range: < 6.1.13
  - product: Network Video Recorders
    range: < 6.1.13
  - product: UniFi OS Server
    range: < 6.0.27
cves:
  - id: CVE-2026-162357
    cvss: 9
    epss: 0.00663
    kev_status: "false"
references:
  - https://cyber.gc.ca/en/alerts-advisories/ubiquiti-security-advisory-av26-1309
  - https://community.ui.com/releases/Security-Advisory-Bulletin-075/b532d872-07a2-4281-aa7a-c276010e5ee6
  - https://community.ui.com/releases
  - https://nvd.nist.gov/vuln/detail/CVE-2026-162357
  - https://cveawg.mitre.org/api/cve/CVE-2026-162357
action_plan:
  priority: elevated
  owners:
    - IT Operations
  mitigation_plan:
    - priority: immediate
      action: Update affected Ubiquiti appliances to the firmware versions 6.1.13, 5.2.18, or 6.0.27 as specified in the advisory.
      owner: IT Operations
      addresses: Ubiquiti hardware vulnerabilities (Bulletin 075)
      evidence: Ubiquiti Community Security Advisory Bulletin 075
    - priority: immediate
      action: Patch all affected Ubiquiti UniFi OS devices to their respective fixed versions defined in this brief.
      owner: Network Administration
      evidence: Fixed versions established by release-bound remediation from CNA data.
    - priority: immediate
      action: Restrict network access to UniFi OS management interfaces from untrusted or public network segments.
      owner: Network Security
      evidence: The vulnerability requires network access to the host device.
updates:
  - at: "2026-12-31T21:19:13Z"
    level: L3
    summary: severity → critical; added CVE-2026-162357
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-162357
---

## Overview

Ubiquiti published Security Advisory Bulletin 075 to address multiple vulnerabilities affecting various networking and storage products. The vulnerabilities impact a wide range of hardware, including Cloud Gateways, Dream Machines, and network storage devices. 

## Recommendation

Administrators should inventory affected Ubiquiti hardware and update firmware to the fixed versions listed below:

* **Upgrade to 6.1.13 or later:** Cloud Gateways, Cloud Keys, Dream Machines, Dream Routers, Dream Wall, Enterprise Firewalls, Enterprise Network Attached Storage, Enterprise Network Video Recorders, Network Attached Storage, and Network Video Recorders.
* **Upgrade to 5.2.18 or later:** Express 7.
* **Upgrade to 6.0.27 or later:** UniFi OS Server.

Monitor the official Ubiquiti Community Security Advisory Bulletin for further details as they are released.
