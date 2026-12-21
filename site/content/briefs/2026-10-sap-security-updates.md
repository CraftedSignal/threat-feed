---
brief_id: brief-2026-10-sap-security-updates
event_id: brief-2026-10-sap-security-updates
revision: 3
activity_at: "2026-12-21T20:20:03Z"
revision_history:
  - revision: 2
    at: "2026-12-21T20:20:03Z"
    checksum: sha256:e574a2c795f53edf202e471e1a7b84082856389658ca9c194e342cb1262284a9
    summary: added CVE-2026-58249 +3
    changed_fields:
      - content
      - lastmod
      - references
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-58249
      - https://nvd.nist.gov/vuln/detail/CVE-2026-89108
      - https://nvd.nist.gov/vuln/detail/CVE-2026-89110
      - https://nvd.nist.gov/vuln/detail/CVE-2026-89111
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:2382f4c8018edc0ebec29ef29f0b0310c28d13450ce0061061c98e9d9c267f75
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: SAP Security Updates - October 2026
slug: 2026-10-sap-security-updates
description: Roundup of SAP security advisories published in October 2026.
date: "2026-10-13T02:31:31Z"
lastmod: "2026-12-21T20:19:25Z"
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
  - SAP
cves:
  - id: CVE-2026-89107
    product: S/4HANA
    cvss: 9.9
    epss: 0.00481
    kev_status: "false"
  - id: CVE-2026-89108
    product: Manufacturing Integration and Intelligence
    cvss: 9.1
    epss: 0.00386
    kev_status: "false"
  - id: CVE-2026-89110
    product: NetWeaver Visual Composer
    cvss: 9.9
    epss: 0.00401
    kev_status: "false"
  - id: CVE-2026-89111
    product: Cloud SDK for Python
    cvss: 10
    epss: 0.00455
    kev_status: "false"
  - id: CVE-2026-58249
    cvss: 7.5
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-58249
  - https://www.cve.org/CVERecord?id=CVE-2026-89107
  - https://me.sap.com/notes/3805589
  - https://www.cve.org/CVERecord?id=CVE-2026-89108
  - https://me.sap.com/notes/3798788
  - https://www.cve.org/CVERecord?id=CVE-2026-89110
  - https://me.sap.com/notes/3797111
  - https://www.cve.org/CVERecord?id=CVE-2026-89111
  - https://github.com/SAP/cloud-sdk-python/security/advisories/GHSA-4mv3-jxxm-9cx2
  - https://www.cve.org/CVERecord?id=CVE-2026-58249
  - https://me.sap.com/notes/3765424
updates:
  - at: "2026-10-13T02:31:31Z"
    level: L1
    summary: posted roundup
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-89107
  - at: "2026-10-13T02:31:33Z"
    level: L2
    summary: added CVE-2026-58249 +3
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-89108
      - https://nvd.nist.gov/vuln/detail/CVE-2026-89110
      - https://nvd.nist.gov/vuln/detail/CVE-2026-89111
      - https://nvd.nist.gov/vuln/detail/CVE-2026-58249
---

## Overview

This selected advisory discusses 5 primary-source subjects. Its unchanged structured risk set tracks 5 CVEs; it is not a complete vendor-release census. Primary disclosure alone does not establish exploitation in the wild; current structured risk and CISA listing metadata are maintained separately.

## Summary

| Subject | Primary product scope | Scope in this owner |
|---|---|---|
| CVE-2026-89107 | SAP S/4HANA (Manage Substitution/Validation Rules) | tracked |
| CVE-2026-89108 | SAP Manufacturing Integration and Intelligence (Configuration Service) | tracked |
| CVE-2026-89110 | SAP NetWeaver Visual Composer | tracked |
| CVE-2026-89111 | SAP Cloud | tracked |
| CVE-2026-58249 | SAP NetWeaver and SAP Web Dispatcher (Internet Communication Manager) | tracked |

## CVE-2026-89107

SAP S/4HANA's 'Manage Substitution/Validation Rules' feature contains a vulnerability where input provided to a domain-specific scripting language is not sufficiently validated. An authenticated attacker with specific privileges can submit crafted input that is interpreted as executable ABAP code, leading to arbitrary code execution and full system compromise.

Affected products:
- S/4HANA

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-89107

## CVE-2026-89108

SAP Manufacturing Integration and Intelligence is vulnerable to a privilege escalation flaw where an attacker with administrative privileges can execute specially crafted requests to create new accounts with elevated privileges on the underlying Java application server, potentially leading to full system compromise.

Affected products:
- Manufacturing Integration and Intelligence

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-89108

## CVE-2026-89110

SAP NetWeaver Visual Composer contains an authorization bypass vulnerability allowing low-privileged authenticated users to trigger internal operations on preconfigured remote systems. Successful exploitation can lead to full remote system compromise, impacting confidentiality, integrity, and availability.

Affected products:
- NetWeaver Visual Composer

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-89110

## CVE-2026-89111

The SAP Cloud SDK for Python is vulnerable to Server-Side Request Forgery (SSRF) during OAuth2 token requests. By manipulating the tenant_subdomain parameter in multi-tenant BTP applications, an attacker can redirect authentication traffic to a malicious server, leading to the exfiltration of sensitive client credentials.

Affected products:
- Cloud SDK for Python

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-89111

## CVE-2026-58249

SAP NetWeaver and Web Dispatcher Internet Communication Manager have a request-validation/memory-handling defect that an unauthenticated attacker could use to crash the affected process. The CNA identifies availability impact, with confidentiality and integrity unaffected. Use SAP Security Note3765424 for the installed component and release.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-58249

## Recommendation

Consult and apply the SAP Security Note linked by each listed CVE for the installed product and release. Follow that note's prerequisites, patch instructions and required manual steps, then verify the resulting component patch level against the note. Treat each product and CVE separately; no single fixed version is asserted for this multi-product roundup. The CNA records identify these note IDs: 3805589, 3798788, 3797111, 3765424.
