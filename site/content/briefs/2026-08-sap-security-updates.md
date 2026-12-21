---
brief_id: brief-2026-08-sap-security-updates
event_id: brief-2026-08-sap-security-updates
revision: 3
activity_at: "2026-12-21T20:27:30Z"
revision_history:
  - revision: 2
    at: "2026-12-21T20:27:30Z"
    checksum: sha256:764ac149cfd1ea54fdc75b9873d3729bc226db71624534c776673f53742106c5
    summary: added CVE-2026-44764 +4
    changed_fields:
      - content
      - lastmod
      - references
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-44764
      - https://nvd.nist.gov/vuln/detail/CVE-2026-44765
      - https://nvd.nist.gov/vuln/detail/CVE-2026-58230
      - https://nvd.nist.gov/vuln/detail/CVE-2026-58243
      - https://nvd.nist.gov/vuln/detail/CVE-2026-66763
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:a714835d36338ea10663ef56fae3d5821e94bc6dde2988fe0948eae2fc11b6fb
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: SAP Security Updates - August 2026
slug: 2026-08-sap-security-updates
description: Roundup of SAP security advisories published in August 2026.
date: "2026-08-11T01:36:23Z"
lastmod: "2026-12-21T20:27:01Z"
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
products:
  - ABAP Development Tools
  - Approuter
  - Manufacturing Integration and Intelligence
  - Manufacturing Integration and Intelligence (MII)
  - NetWeaver AS ABAP
  - SAP BusinessObjects Business Intelligence Platform
cves:
  - id: CVE-2026-34265
    cvss: 9.8
    epss: 0.00873
    kev_status: "false"
  - id: CVE-2026-44758
    cvss: 9.1
    kev_status: unknown
  - id: CVE-2026-44763
    cvss: 7.6
    kev_status: unknown
  - id: CVE-2026-44764
    cvss: 7.3
    kev_status: unknown
  - id: CVE-2026-44765
    cvss: 7.3
    kev_status: unknown
  - id: CVE-2026-58230
    cvss: 7
    kev_status: unknown
  - id: CVE-2026-58243
    cvss: 8.8
    kev_status: unknown
  - id: CVE-2026-66763
    cvss: 7.9
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-44758
  - https://nvd.nist.gov/vuln/detail/CVE-2026-44763
  - https://nvd.nist.gov/vuln/detail/CVE-2026-44764
  - https://nvd.nist.gov/vuln/detail/CVE-2026-44765
  - https://nvd.nist.gov/vuln/detail/CVE-2026-58230
  - https://nvd.nist.gov/vuln/detail/CVE-2026-58243
  - https://nvd.nist.gov/vuln/detail/CVE-2026-66763
  - https://www.cve.org/CVERecord?id=CVE-2026-34265
  - https://me.sap.com/notes/3714806
  - https://www.cve.org/CVERecord?id=CVE-2026-44758
  - https://me.sap.com/notes/3758900
  - https://www.cve.org/CVERecord?id=CVE-2026-44763
  - https://me.sap.com/notes/3759854
  - https://www.cve.org/CVERecord?id=CVE-2026-44764
  - https://me.sap.com/notes/3758910
  - https://www.cve.org/CVERecord?id=CVE-2026-44765
  - https://me.sap.com/notes/3758657
  - https://www.cve.org/CVERecord?id=CVE-2026-58230
  - https://me.sap.com/notes/3786038
  - https://www.cve.org/CVERecord?id=CVE-2026-58243
  - https://me.sap.com/notes/3772411
  - https://www.cve.org/CVERecord?id=CVE-2026-66763
  - https://me.sap.com/notes/3756565
updates:
  - at: "2026-08-11T01:37:06Z"
    level: L2
    summary: added CVE-2026-44764 +4
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-44764
      - https://nvd.nist.gov/vuln/detail/CVE-2026-44765
      - https://nvd.nist.gov/vuln/detail/CVE-2026-58230
      - https://nvd.nist.gov/vuln/detail/CVE-2026-58243
      - https://nvd.nist.gov/vuln/detail/CVE-2026-66763
---

## Overview

This selected advisory discusses 8 primary-source subjects. Its unchanged structured risk set tracks 8 CVEs; it is not a complete vendor-release census. Primary disclosure alone does not establish exploitation in the wild; current structured risk and CISA listing metadata are maintained separately.

## Summary

| Subject | Primary product scope | Scope in this owner |
|---|---|---|
| CVE-2026-34265 | SAP NetWeaver and ABAP Platform | tracked |
| CVE-2026-44758 | SAP Manufacturing Integration and Intelligence | tracked |
| CVE-2026-44763 | SAP Manufacturing Integration and Intelligence | tracked |
| CVE-2026-44764 | SAP Manufacturing Integration and Intelligence | tracked |
| CVE-2026-44765 | SAP Manufacturing Integration and Intelligence | tracked |
| CVE-2026-58230 | SAP Business AI Platform (Approuter) | tracked |
| CVE-2026-58243 | SAP ABAP Developer Tools | tracked |
| CVE-2026-66763 | SAP BusinessObjects Business Intelligence Platform (Central Management Server) | tracked |

## CVE-2026-34265

CVE-2026-34265 is a critical vulnerability in the SAP NetWeaver Application Server ABAP DIAG protocol parsing logic. An unauthenticated attacker can exploit this flaw to cause memory corruption, potentially leading to unauthorized disclosure of sensitive system information or a denial-of-service condition affecting system availability.

Affected products:
- NetWeaver Application Server ABAP

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-34265

## CVE-2026-44758

SAP Manufacturing Integration and Intelligence (MII) is susceptible to a command injection vulnerability due to insufficient input validation. An attacker with high-level privileges can supply crafted input that results in arbitrary operating system command execution, potentially compromising the confidentiality, integrity, and availability of the affected system.

Affected products:
- Manufacturing Integration and Intelligence (MII)

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-44758

## CVE-2026-44763

SAP Manufacturing Integration and Intelligence is susceptible to a path traversal vulnerability due to insufficient validation of file paths in certain functions. A privileged attacker can use specially crafted input to write files to arbitrary locations on the host system. Successful exploitation requires a secondary interaction by a legitimate user and compromises the confidentiality, integrity, and availability of the affected system.

Affected products:
- Manufacturing Integration and Intelligence

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-44763

## CVE-2026-44764

SAP Manufacturing Integration and Intelligence is vulnerable to a missing authorization check in the Cost Servlet, allowing an unauthenticated attacker to manipulate business data. By sending crafted requests with specific parameter values, an attacker can perform unauthorized read, create, modify, or delete operations, impacting the overall system confidentiality, integrity, and availability.

Affected products:
- Manufacturing Integration and Intelligence

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-44764

## CVE-2026-44765

SAP Manufacturing Integration and Intelligence contains a missing authorization check vulnerability allowing unauthenticated remote attackers to interact with scheduling functions. Exploitation allows for the unauthorized retrieval, creation, modification, or deletion of application-managed scheduling data.

Affected products:
- Manufacturing Integration and Intelligence

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-44765

## CVE-2026-58230

SAP Approuter contains a vulnerability where insufficient validation of token content under specific, non-default configurations allows an unauthenticated attacker to redirect sensitive credential material to an attacker-controlled destination. While exploitation requires high complexity due to prerequisite environmental conditions, successful execution leads to a high impact on confidentiality.

Affected products:
- Approuter

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-58230

## CVE-2026-58243

SAP ABAP Development Tools fails to perform adequate authorization checks, enabling low-privileged users to execute unauthorized database operations against SAP NetWeaver AS ABAP. This vulnerability allows an attacker to read or modify sensitive application data and disrupt service availability, posing a high risk to confidentiality, integrity, and availability.

Affected products:
- ABAP Development Tools
- NetWeaver AS ABAP

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-58243

## CVE-2026-66763

SAP BusinessObjects BI Platform Central Management Server can expose stored user-object credentials to a highly privileged local attacker. The CNA identifies confidentiality/integrity impact and no availability impact. Follow SAP Security Note3756565 for the applicable Enterprise430/2025/2027 release; these are affected release labels, not fixed-version promises.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-66763

## Recommendation

Consult and apply the SAP Security Note linked by each listed CVE for the installed product and release. Follow that note's prerequisites, patch instructions and required manual steps, then verify the resulting component patch level against the note. Treat each product and CVE separately; no single fixed version is asserted for this multi-product roundup. The CNA records identify these note IDs: 3714806, 3758900, 3759854, 3758910, 3758657, 3786038, 3772411, 3756565.
