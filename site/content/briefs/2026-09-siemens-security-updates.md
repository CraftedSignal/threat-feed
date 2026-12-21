---
brief_id: brief-2026-09-siemens-security-updates
event_id: brief-2026-09-siemens-security-updates
revision: 3
activity_at: "2026-12-21T19:39:34Z"
revision_history:
  - revision: 2
    at: "2026-12-21T19:39:34Z"
    checksum: sha256:d5200020f88c51b42be264687bf973c8850cf1611e104ddda07f92797339ed82
    summary: added CVE-2026-34223 +4
    changed_fields:
      - content
      - lastmod
      - references
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-34223
      - https://nvd.nist.gov/vuln/detail/CVE-2026-62646
      - https://nvd.nist.gov/vuln/detail/CVE-2026-62647
      - https://nvd.nist.gov/vuln/detail/CVE-2026-62648
      - https://nvd.nist.gov/vuln/detail/CVE-2026-67367
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:9b3c42b5f75f6cb747eff7ab11e6285252b6b5b5b326fbf8faec21c9c39e27fa
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Siemens Security Updates - September 2026
slug: 2026-09-siemens-security-updates
description: Roundup of Siemens security advisories published in September 2026.
date: "2026-09-08T09:40:10Z"
lastmod: "2026-12-21T19:39:05Z"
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
  - Siemens
cves:
  - id: CVE-2026-50093
    product: Siveillance Control Pro (< V3.0.12.2173)
    cvss: 9
    epss: 0.00215
    kev_status: "false"
  - id: CVE-2026-62645
    product: Reyrolle 7SR5 (< V2.70)
    cvss: 9.8
    kev_status: unknown
  - id: CVE-2026-34223
    product: Desigo CC ClickOnce Client
    cvss: 8.2
    kev_status: unknown
  - id: CVE-2026-62646
    product: Reyrolle 7SR5 (< V2.70)
    cvss: 7.4
    kev_status: unknown
  - id: CVE-2026-62647
    product: Reyrolle 7SR5 (< V2.70)
    cvss: 7.4
    kev_status: unknown
  - id: CVE-2026-62648
    product: Reyrolle 7SR5 (< V2.70)
    cvss: 7.5
    kev_status: unknown
  - id: CVE-2026-62650
    cvss: 8.8
    epss: 0.00319
    kev_status: "false"
  - id: CVE-2026-62649
    kev_status: unknown
  - id: CVE-2026-67367
    kev_status: unknown
references:
  - https://www.cve.org/CVERecord?id=CVE-2026-50093
  - https://cert-portal.siemens.com/productcert/html/ssa-254516.html
  - https://www.cve.org/CVERecord?id=CVE-2026-62645
  - https://cert-portal.siemens.com/productcert/html/ssa-142885.html
  - https://www.cve.org/CVERecord?id=CVE-2026-34223
  - https://cert-portal.siemens.com/productcert/html/ssa-330084.html
  - https://www.cve.org/CVERecord?id=CVE-2026-62646
  - https://www.cve.org/CVERecord?id=CVE-2026-62647
  - https://www.cve.org/CVERecord?id=CVE-2026-62648
  - https://www.cve.org/CVERecord?id=CVE-2026-62650
  - https://www.cve.org/CVERecord?id=CVE-2026-62649
updates:
  - at: "2026-09-08T09:40:16Z"
    level: L2
    summary: added CVE-2026-34223 +4
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-34223
      - https://nvd.nist.gov/vuln/detail/CVE-2026-62646
      - https://nvd.nist.gov/vuln/detail/CVE-2026-62647
      - https://nvd.nist.gov/vuln/detail/CVE-2026-62648
      - https://nvd.nist.gov/vuln/detail/CVE-2026-67367
---

## Overview

This selected advisory discusses 8 primary-source subjects. Its unchanged structured risk set tracks 7 CVEs; it is not a complete vendor-release census. Retained contextual subjects outside that tracked/reconciled risk scope: CVE-2026-62649. Their risk must not be inferred from neighbouring tracked subjects. Primary disclosure alone does not establish exploitation in the wild; current structured risk and CISA listing metadata are maintained separately.

## Summary

| Subject | Primary product scope | Scope in this owner |
|---|---|---|
| CVE-2026-50093 | Siveillance Control Pro V3.0; Siveillance Control Pro V4.0; Siveillance Control V3.0; Siveillance Control V4.0 | tracked |
| CVE-2026-62645 | Reyrolle 7SR5 | tracked |
| CVE-2026-34223 | Desigo CC ClickOnce Client V6; Desigo CC ClickOnce Client V7; Desigo CC Installed Client V6; Desigo CC Installed Client V7 | tracked |
| CVE-2026-62646 | Reyrolle 7SR5 | tracked |
| CVE-2026-62647 | Reyrolle 7SR5 | tracked |
| CVE-2026-62648 | Reyrolle 7SR5 | tracked |
| CVE-2026-62650 | Reyrolle 7SR5 | tracked |
| CVE-2026-62649 | Reyrolle 7SR5 | context only |

## CVE-2026-50093

The OIS web module in Siveillance Control/Control Pro permits arbitrary file upload. The vendor assessment requires adjacent-network access and low privileges. Successful exploitation could enable root access; no completed compromise is established. Use the fixed branch matching the product: Control Pro3.0→3.0.12.2173, Pro4.0→4.0.9.2178, Control3.0→3.0.22.2177, Control4.0→4.0.11.2177.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-50093

## CVE-2026-62645

A vulnerability in the Reyrolle 7SR5 web interface allows for the calculation of valid session IDs due to weak session management. An attacker can exploit this to bypass authentication and gain unauthorized administrative access to the device, potentially leading to full control over the relay unit.

Affected products:
- Reyrolle 7SR5 (< V2.70)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-62645





Related in this roundup: [CVE-2026-62646](#cve-2026-62646), [CVE-2026-62647](#cve-2026-62647), [CVE-2026-62648](#cve-2026-62648), [CVE-2026-62649](#cve-2026-62649), [CVE-2026-62650](#cve-2026-62650).

## CVE-2026-34223

The client-code-execution/file-write issue requires a malicious graphics document to be displayed by a sufficiently privileged user. The CNA's structured affected entries mark ClickOnce ClientV6/V7 and Installed ClientV6/V7 affected. They explicitly mark Desigo CC familyV8/V9 and Flex ClientV6/V7 unaffected, despite the broader enumeration in the description's introductory sentence. Follow the vendor's exact client/version matrix; do not apply the affected label to every Desigo family.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-34223

## CVE-2026-62646

A vulnerability in Siemens Reyrolle 7SR5 relays versions prior to V2.70 allows an unauthenticated remote attacker to predict or brute-force session identifiers due to insufficient entropy in the generation algorithm. This flaw permits session hijacking and authentication bypass.

Affected products:
- Reyrolle 7SR5 (< V2.70)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-62646





Related in this roundup: [CVE-2026-62645](#cve-2026-62645), [CVE-2026-62647](#cve-2026-62647), [CVE-2026-62648](#cve-2026-62648), [CVE-2026-62649](#cve-2026-62649), [CVE-2026-62650](#cve-2026-62650).

## CVE-2026-62647

Siemens Reyrolle 7SR5 relays prior to version V2.70 utilize an insufficiently initialized random number generator for security-sensitive values, such as session identifiers. This flaw allows an unauthenticated remote attacker to predict these values, facilitating session hijacking and unauthorized access to the device.

Affected products:
- Reyrolle 7SR5 (< V2.70)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-62647




Related in this roundup: [CVE-2026-62645](#cve-2026-62645), [CVE-2026-62646](#cve-2026-62646), [CVE-2026-62648](#cve-2026-62648), [CVE-2026-62649](#cve-2026-62649), [CVE-2026-62650](#cve-2026-62650).

## CVE-2026-62648

A vulnerability in the Reyrolle 7SR5 protective relay device allows an unauthenticated remote attacker to trigger an out-of-bounds write via an overly long URL component in pre-authenticated HTTP messages. This vulnerability results in a device crash and reboot, leading to a denial-of-service condition.

Affected products:
- Reyrolle 7SR5 (< V2.70)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-62648



Related in this roundup: [CVE-2026-62645](#cve-2026-62645), [CVE-2026-62646](#cve-2026-62646), [CVE-2026-62647](#cve-2026-62647), [CVE-2026-62649](#cve-2026-62649), [CVE-2026-62650](#cve-2026-62650).

## CVE-2026-62649

Reyrolle7SR5 before2.70 has a web-server resource-management defect under concurrent HTTP requests. An unauthenticated remote attacker could cause device crash/reboot and denial of service. Use the matching Siemens fixed release; this contextual subject has no tracked risk tuple in this owner.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-62649

## CVE-2026-62650

A vulnerability in the web-based management interface of Reyrolle 7SR5 relays allows an authenticated, low-privileged remote attacker to bypass RBAC restrictions due to insufficient server-side authorization checks. This flaw enables privilege escalation to an administrative level.

Affected products:
- Reyrolle 7SR5 (< V2.70)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-62650

Related in this roundup: [CVE-2026-62645](#cve-2026-62645), [CVE-2026-62646](#cve-2026-62646), [CVE-2026-62647](#cve-2026-62647), [CVE-2026-62648](#cve-2026-62648), [CVE-2026-62649](#cve-2026-62649).

## Recommendation

Apply the Siemens product-specific remediation in each CNA-linked SSA for the installed product and version, then verify the deployed build against that SSA. For CVE-2026-50093, the fixed branches are Siveillance Control Pro V3.0.12.2173 and V4.0.9.2178, and Siveillance Control V3.0.22.2177 and V4.0.11.2177 (or later within the appropriate product branch). Other Desigo CC and Reyrolle subjects require their own advisories; those four Siveillance versions are not universal fixes. Restrict management reachability while the relevant product update is scheduled.
