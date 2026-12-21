---
brief_id: brief-2026-12-08-malcolm-vulnerabilities
event_id: brief-2026-12-08-malcolm-vulnerabilities
revision: 2
activity_at: "2026-12-08T17:51:26Z"
revision_history:
  - revision: 2
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:b57d09701fde3525e066b44ff3b25a0345f64701e2a4f6c319bdb282437224fb
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'Malcolm: Multiple security vulnerabilities'
slug: 2026-12-malcolm-vulnerabilities
description: CISA has released an advisory for multiple vulnerabilities in the Malcolm network traffic analysis tool that could allow attackers to perform unauthorized actions or gain elevated privileges.
date: "2026-12-08T17:51:26Z"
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
  - Malcolm
products:
  - Malcolm
cves:
  - id: CVE-2026-117672
    kev_status: "false"
  - id: CVE-2026-129519
    kev_status: "false"
  - id: CVE-2026-130431
    kev_status: "false"
  - id: CVE-2026-131908
    kev_status: "false"
  - id: CVE-2026-133559
    kev_status: "false"
  - id: CVE-2026-133567
    kev_status: "false"
  - id: CVE-2026-134586
    kev_status: "false"
  - id: CVE-2026-134901
    kev_status: "false"
  - id: CVE-2026-140180
    kev_status: "false"
  - id: CVE-2026-140264
    epss: 0.01277
    kev_status: "false"
references:
  - https://www.cisa.gov/news-events/ics-advisories/icsa-26-342-02
---

## Overview
Malcolm is affected by multiple security vulnerabilities. These include sensitive information exposure (CVE-2026-117672), Server-Side Request Forgery (CVE-2026-129519), improper certificate validation (CVE-2026-130431, CVE-2026-133559), stored Cross-site Scripting (CVE-2026-131908), authentication bypasses (CVE-2026-133567, CVE-2026-140180), path traversal (CVE-2026-134586, CVE-2026-140264), and improper authorization (CVE-2026-134901). 

## Attack Chain
Successful exploitation could allow an attacker to read and write data, bypass login requirements, inject fabricated indicators, leak exception details, or execute scripts. Specifically:
- CVE-2026-133559 affects deployments using NETBOX_MODE=remote.
- CVE-2026-134586 involves installer execution with root privileges.
- CVE-2026-140264 involves startup script execution with root privileges.

## Impact
Successful exploitation could result in unauthorized access, credential exposure, or arbitrary code execution with elevated privileges.

## Recommendation
These vulnerabilities have been addressed in Malcolm v26.11.0. Organizations should apply security best practices for ICS, including minimizing network exposure by isolating control systems from the internet and utilizing firewalls.
