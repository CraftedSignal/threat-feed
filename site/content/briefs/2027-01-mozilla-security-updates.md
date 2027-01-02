---
brief_id: brief-2027-01-mozilla-security-updates
event_id: brief-2027-01-mozilla-security-updates
revision: 3
activity_at: "2027-01-02T02:47:29Z"
revision_history:
  - revision: 2
    at: "2027-01-02T02:43:30Z"
    checksum: sha256:17d19141bac68dde52e5d77d1f582daf06fefcdbe1003334756723d6d57f2e08
    summary: added CVE-2026-147704, CVE-2026-147705, CVE-2026-147707
    changed_fields:
      - content
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-147704
      - https://nvd.nist.gov/vuln/detail/CVE-2026-147705
      - https://nvd.nist.gov/vuln/detail/CVE-2026-147707
  - revision: 3
    at: "2027-01-02T02:47:29Z"
    checksum: sha256:c285ee6d00f88a461134fa2270559d9ade3e478ee88c35d59d5f6d15b9512149
    summary: added CVE-2026-147704, CVE-2026-147705, CVE-2026-147707
    changed_fields:
      - content
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-147704
      - https://nvd.nist.gov/vuln/detail/CVE-2026-147705
      - https://nvd.nist.gov/vuln/detail/CVE-2026-147707
title: Mozilla Security Updates - January 2027
slug: 2027-01-mozilla-security-updates
description: Roundup of Mozilla security advisories published in January 2027.
date: "2027-01-02T02:29:34Z"
lastmod: "2027-01-02T02:42:10Z"
type: threat
types:
  - threat
severities:
  - high
exploitation_evidence:
  status: unknown
tags:
  - roundup
vendors:
  - Mozilla
cve_verification:
  CVE-2026-147031:
    status: verified
    source: cve_program
    checked_at: 2027-01-02T02:42:09.76226336Z
  CVE-2026-147704:
    status: verified
    source: nvd
    checked_at: 2027-01-02T02:42:10.013586336Z
  CVE-2026-147705:
    status: verified
    source: nvd
    checked_at: 2027-01-02T02:42:10.299218882Z
  CVE-2026-147707:
    status: verified
    source: nvd
    checked_at: 2027-01-02T02:42:10.550546208Z
cves:
  - id: CVE-2026-147031
    product: Firefox (< 162)
    kev_status: "false"
  - id: CVE-2026-147704
    cvss: 7.5
    epss: 0.00238
    kev_status: "false"
  - id: CVE-2026-147705
    cvss: 9.1
    epss: 0.00413
    kev_status: "false"
  - id: CVE-2026-147707
    cvss: 9.8
    epss: 0.00566
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-147707
updates:
  - at: "2027-01-02T02:29:34Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-147031
  - at: "2027-01-02T02:42:10Z"
    level: L2
    summary: added CVE-2026-147704, CVE-2026-147705, CVE-2026-147707
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-147704
      - https://nvd.nist.gov/vuln/detail/CVE-2026-147705
      - https://nvd.nist.gov/vuln/detail/CVE-2026-147707
---

## Overview

This roundup covers 4 Mozilla security vulnerabilities. CVSS base scores range from 7.5 to 9.8. None are reported as actively exploited at the time of release. The issues affect Firefox.

## Summary

| CVE | Product | Severity | CVSS | EPSS | KEV | Source |
|-----|---------|----------|------|------|-----|--------|
| [CVE-2026-147031](#cve-2026-147031) | Firefox (< 162) |  |  |  | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-147031) (authoritative) |
| [CVE-2026-147704](#cve-2026-147704) | n/a | High | 7.5 | 0.24% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-147704) (authoritative) |
| [CVE-2026-147705](#cve-2026-147705) | n/a | Critical | 9.1 | 0.41% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-147705) (authoritative) |
| [CVE-2026-147707](#cve-2026-147707) | n/a | Critical | 9.8 | 0.57% | no | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-147707) (authoritative) |


## Recommendation

Review affected products and apply Mozilla's January 2027 security updates.

## CVE-2026-147031

An incorrect boundary conditions vulnerability exists in the Web Audio component of Mozilla Firefox and Thunderbird, fixed in versions 162, Firefox ESR 115.47, Firefox ESR 153.9, Thunderbird 162, and Thunderbird 153.9.

Affected products:
- Firefox (< 162)
- Firefox ESR (< 115.47)
- Firefox ESR (< 153.9)
- Thunderbird (< 162)
- Thunderbird (< 153.9)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-147031

## CVE-2026-147704

Mozilla Thunderbird incorrectly processed email addresses within S/MIME certificate parts not covered by name constraints, allowing the holder of a name-constrained intermediate certificate to spoof signed messages from outside permitted domains and potentially intercept encrypted messages.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-147704

## CVE-2026-147705

A vulnerability in Mozilla Thunderbird prior to versions 162 and 153.9 involves improper handling of LF line endings when writing messages to local mbox folders, such as during folder compaction. A body line beginning with 'From ' could be stored without escaping, leading to incorrect reindexing where the remainder of the message is treated as a separate message with attacker-controlled headers and internal flags. This can be leveraged to spoof feed articles and bypass remote content blocking mechanisms.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-147705

## CVE-2026-147707

Mozilla Thunderbird before 162 and 153.9 contains a vulnerability involving calendar invitations using a quoted VALUE parameter to inject iCalendar content lines. When a user adds the event to a calendar, the injected content is written into the event, allowing an attacker to specify arbitrary organizers and attendees. On CalDAV servers that handle scheduling, this can cause the server to send meeting invitations in the user's name to the specified attendees.

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-147707
