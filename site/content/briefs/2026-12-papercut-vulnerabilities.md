---
brief_id: brief-2026-12-31-papercut-vulnerabilities
event_id: brief-2026-12-31-papercut-vulnerabilities
revision: 2
activity_at: "2026-12-31T14:23:41Z"
revision_history:
  - revision: 2
    at: "2027-01-01T13:02:42Z"
    checksum: sha256:5246d546a83e312493eb07bf6cfeb4ebeeaf17baf33cdaf2b2b293bfc0bd4b31
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Multiple Vulnerabilities in PaperCut NG and MF
slug: 2026-12-papercut-vulnerabilities
description: PaperCut NG and MF are affected by four vulnerabilities, all of which are listed in the CISA Known Exploited Vulnerabilities Catalog.
date: "2026-12-31T14:23:41Z"
type: threat
types:
  - threat
severities:
  - critical
exploited: true
exploitation_evidence:
  status: confirmed_active
  source_url: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  observed_at: "2026-12-31T14:23:41Z"
  confidence: high
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: likely
cpes:
  - cpe:2.3:a:papercut:papercut_mf:*:*:*:*:*:*:*:*
  - cpe:2.3:a:papercut:papercut_ng:*:*:*:*:*:*:*:*
tags:
  - vulnerability
  - cve
  - print-management
vendors:
  - PaperCut
products:
  - NG, MF
  - PaperCut MF
  - PaperCut NG
  - PaperCut NG/MF
product_versions:
  - product: NG, MF
    range: < 25.0.15
  - product: NG, MF
    range: < 26.0.8
  - product: PaperCut NG/MF
    range: < 25.0.14
  - product: PaperCut NG/MF
    range: '>= 26.0.0, < 26.0.7'
affected_os:
  - Windows
  - MacOS
  - Linux
cves:
  - id: CVE-2026-160616
    cvss: 6.5
    epss: 0.0054
    kev: true
    kev_status: "true"
  - id: CVE-2026-160618
    cvss: 4.9
    epss: 0.00613
    kev: true
    kev_status: "true"
  - id: CVE-2026-160619
    epss: 0.03891
    kev: true
    kev_status: "true"
  - id: CVE-2026-94182
    epss: 0.01693
    kev: true
    kev_status: "true"
references:
  - https://cyber.gc.ca/en/alerts-advisories/papercut-security-advisory-av26-1305
  - https://cisa.gov/known-exploited-vulnerabilities-catalog
  - https://cveawg.mitre.org/api/cve/CVE-2026-160616
  - https://cveawg.mitre.org/api/cve/CVE-2026-160618
  - https://cveawg.mitre.org/api/cve/CVE-2026-160619
  - https://cveawg.mitre.org/api/cve/CVE-2026-94182
---

## Overview
PaperCut has disclosed four vulnerabilities affecting PaperCut NG and MF. The Cybersecurity and Infrastructure Security Agency (CISA) added CVE-2026-160616, CVE-2026-160618, CVE-2026-160619, and CVE-2026-94182 to its Known Exploited Vulnerabilities (KEV) Catalog on December 30, 2026.

## Vulnerability Details
### CVE-2026-160616
An external API in PaperCut NG/MF fails to enforce all permission checks, allowing an authenticated, non-privileged attacker with network access to the API to modify restricted configuration and integration settings and remove security controls.

### CVE-2026-160618
PaperCut MF does not adequately validate the destination folder supplied with scan jobs submitted through an external API. On servers with a scan-to-folder action configured, an attacker with privileged access and network access to the API can write files with attacker-controlled content to any folder writable by the Application Server account.

### CVE-2026-160619
PaperCut MF device integrations may deserialize untrusted data. This allows an unauthenticated attacker with network access who can write a crafted file into a sensitive location to execute arbitrary code with the privileges of the application server.

### CVE-2026-94182
A weak authentication vulnerability exists in the XML-RPC system of PaperCut NG/MF. Under some circumstances, an attacker can obtain a valid token to abuse restricted functionality.

## Remediation
- For CVE-2026-160616, CVE-2026-160618, and CVE-2026-160619: Upgrade to 26.0.8 or later for the 26.x branch; 25.0.15 or later for the 25.x branch.
- For CVE-2026-94182: Upgrade to 26.0.7 or later for the 26.x branch; 25.0.14 or later for the 25.x branch.
