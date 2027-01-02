---
brief_id: brief-2026-11-sap-security-updates
event_id: brief-2026-11-sap-security-updates
revision: 7
activity_at: "2026-12-21T21:52:20Z"
revision_history:
  - revision: 2
    at: "2026-11-10T02:06:39Z"
    checksum: sha256:9c6bd1f14c5e87506321bea074fb426bb859c360577bd4503f1163822b54e8f3
    summary: added CVE-2026-109800
    changed_fields:
      - content
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-109807
  - revision: 3
    at: "2026-11-10T02:09:13Z"
    checksum: sha256:6e70656461ce37d0d117ef7524c3809a42e74368ec6bb1996c2269d272bd85bc
    summary: added CVE-2026-109806 +2
    changed_fields:
      - content
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-76970
  - revision: 4
    at: "2026-12-21T21:52:20Z"
    checksum: sha256:ff55a8f5f600bc88dfa398593329ca7b72f58a09f55862998a4077bc823b255b
    summary: added CVE-2026-109806 +2
    changed_fields:
      - claim_state
      - content
      - lastmod
      - references
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-76970
  - revision: 5
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:b2f122513c649a2d69e488daceb504ff0c0da30385d35f8949cce01e7a83d5e3
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 6
    at: "2026-12-27T00:02:03Z"
    checksum: sha256:94495aa95ed3247c45270b810c9769b7ab83144082598f7fab64b24b5049f1a0
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 7
    at: "2027-01-02T11:34:04Z"
    checksum: sha256:8608a6eb092299be5adc77a7cee255370d535abc3370229df457cfcfaf848c89
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: SAP Security Updates - November 2026
slug: 2026-11-sap-security-updates
description: Roundup of SAP security advisories published in November 2026.
date: "2026-11-10T02:00:57Z"
lastmod: "2026-12-21T21:51:56Z"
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
  - id: CVE-2026-109795
    product: NetWeaver
    cvss: 9.9
    epss: 0.00543
    kev_status: "false"
  - id: CVE-2026-109798
    product: BusinessObjects Business Intelligence Platform
    cvss: 9.1
    kev_status: "false"
  - id: CVE-2026-109803
    product: NetWeaver Knowledge Management
    cvss: 9.9
    kev_status: "false"
  - id: CVE-2026-120017
    product: NetWeaver AS ABAP
    cvss: 10
    epss: 0.01286
    kev: true
    kev_status: "true"
  - id: CVE-2026-76964
    product: NetWeaver Application Server ABAP
    cvss: 10
    epss: 0.01745
    kev_status: "false"
  - id: CVE-2026-76965
    cvss: 9.9
    kev_status: "false"
  - id: CVE-2026-89103
    product: SAP Gateway
    cvss: 10
    kev_status: "false"
  - id: CVE-2026-89119
    product: Web Dispatcher
    cvss: 9.6
    kev_status: "false"
  - id: CVE-2026-89126
    cvss: 10
    kev_status: "false"
  - id: CVE-2026-109800
    cvss: 7.7
    kev_status: "false"
  - id: CVE-2026-109794
    cvss: 7.5
    kev_status: "false"
  - id: CVE-2026-109799
    cvss: 7.5
    kev_status: "false"
  - id: CVE-2026-109797
    cvss: 7.1
    kev_status: "false"
  - id: CVE-2026-109804
    cvss: 7.5
    kev_status: "false"
  - id: CVE-2026-109807
    cvss: 7.5
    kev_status: "false"
  - id: CVE-2026-120008
    cvss: 8.2
    kev_status: "false"
  - id: CVE-2026-109793
    cvss: 7.5
    kev_status: "false"
  - id: CVE-2026-109806
    cvss: 7.5
    kev_status: "false"
  - id: CVE-2026-120014
    cvss: 7.6
    kev_status: "false"
  - id: CVE-2026-76970
    cvss: 7.5
    kev_status: "false"
  - id: CVE-2026-120009
    kev_status: unknown
  - id: CVE-2026-120010
    kev_status: unknown
  - id: CVE-2026-120015
    kev_status: unknown
  - id: CVE-2026-76966
    kev_status: unknown
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-76970
  - https://www.cve.org/CVERecord?id=CVE-2026-109795
  - https://me.sap.com/notes/3834842
  - https://www.cve.org/CVERecord?id=CVE-2026-109798
  - https://me.sap.com/notes/3799117
  - https://www.cve.org/CVERecord?id=CVE-2026-109803
  - https://me.sap.com/notes/3809153
  - https://www.cve.org/CVERecord?id=CVE-2026-120017
  - https://me.sap.com/notes/3849308
  - https://www.cve.org/CVERecord?id=CVE-2026-76964
  - https://me.sap.com/notes/3778530
  - https://www.cve.org/CVERecord?id=CVE-2026-76965
  - https://me.sap.com/notes/3792735
  - https://www.cve.org/CVERecord?id=CVE-2026-89103
  - https://me.sap.com/notes/3798345
  - https://www.cve.org/CVERecord?id=CVE-2026-89119
  - https://me.sap.com/notes/3804858
  - https://www.cve.org/CVERecord?id=CVE-2026-89126
  - https://me.sap.com/notes/3778556
  - https://www.cve.org/CVERecord?id=CVE-2026-109800
  - https://me.sap.com/notes/3803832
  - https://www.cve.org/CVERecord?id=CVE-2026-109794
  - https://me.sap.com/notes/3805681
  - https://www.cve.org/CVERecord?id=CVE-2026-109799
  - https://github.com/SAP/cloud-sdk-python/security/advisories/GHSA-93m8-crj2-v997
  - https://www.cve.org/CVERecord?id=CVE-2026-109797
  - https://github.com/SAP/astonish/security/advisories/GHSA-93c9-96j8-4vg9
  - https://www.cve.org/CVERecord?id=CVE-2026-109804
  - https://me.sap.com/notes/3808552
  - https://www.cve.org/CVERecord?id=CVE-2026-109807
  - https://me.sap.com/notes/3809934
  - https://www.cve.org/CVERecord?id=CVE-2026-120008
  - https://me.sap.com/notes/3809953
  - https://www.cve.org/CVERecord?id=CVE-2026-109793
  - https://me.sap.com/notes/3808627
  - https://www.cve.org/CVERecord?id=CVE-2026-109806
  - https://www.cve.org/CVERecord?id=CVE-2026-120014
  - https://www.cve.org/CVERecord?id=CVE-2026-76970
  - https://me.sap.com/notes/3792915
  - https://www.cve.org/CVERecord?id=CVE-2026-120009
  - https://me.sap.com/notes/3833364
  - https://url.sap/sapsecuritypatchday
  - https://www.cve.org/CVERecord?id=CVE-2026-120010
  - https://me.sap.com/notes/3805570
  - https://www.cve.org/CVERecord?id=CVE-2026-120015
  - https://me.sap.com/notes/3842766
  - https://www.cve.org/CVERecord?id=CVE-2026-76966
  - https://me.sap.com/notes/3769130
updates:
  - at: "2026-11-10T02:07:58Z"
    level: L2
    summary: added CVE-2026-109794 +1
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-120010
  - at: "2026-11-10T02:08:00Z"
    level: L2
    summary: added CVE-2026-109797 +1
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-120014
  - at: "2026-11-10T02:08:01Z"
    level: L2
    summary: added CVE-2026-109807 +1
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-120015
  - at: "2026-11-10T02:08:06Z"
    level: L2
    summary: added CVE-2026-109793
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-76966
  - at: "2026-11-10T02:08:07Z"
    level: L2
    summary: added CVE-2026-109806 +2
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-76970
---

## Overview

This selected advisory discusses 24 primary-source subjects. Its unchanged structured risk set tracks 20 CVEs; it is not a complete vendor-release census. Retained contextual subjects outside that tracked/reconciled risk scope: CVE-2026-120009, CVE-2026-120010, CVE-2026-120015, CVE-2026-76966. Their risk must not be inferred from neighbouring tracked subjects. Primary disclosure alone does not establish exploitation in the wild; current structured risk and CISA listing metadata are maintained separately.

## Summary

| Subject | Primary product scope | Scope in this owner |
|---|---|---|
| CVE-2026-109795 | S4CRM | tracked |
| CVE-2026-109798 | SAP BusinessObjects Business Intelligence Platform (Web Intelligence) | tracked |
| CVE-2026-109803 | SAP NetWeaver Knowledge Management (XML Forms) | tracked |
| CVE-2026-120017 | SAP NetWeaver AS ABAP and ABAP Platform (SAML2 Service Provider) | tracked |
| CVE-2026-76964 | SAP NetWeaver AS ABAP (Internet Communication Manager) | tracked |
| CVE-2026-76965 | SAP NetWeaver and ABAP Platform | tracked |
| CVE-2026-89103 | SAP Gateway | tracked |
| CVE-2026-89119 | SAP Web Dispatcher and Internet Communication Manager | tracked |
| CVE-2026-89126 | SAP Web Dispatcher | tracked |
| CVE-2026-109800 | SAP Web Dispatcher | tracked |
| CVE-2026-109794 | SAP NetWeaver Application Server ABAP, ABAP Platform and SAP Web Dispatcher | tracked |
| CVE-2026-109799 | SAP Cloud SDK for Python | tracked |
| CVE-2026-109797 | SAP/astonish | tracked |
| CVE-2026-109804 | SAP NetWeaver (SAP Message Server) | tracked |
| CVE-2026-109807 | SAP NetWeaver (Internet Graphics Service) | tracked |
| CVE-2026-120008 | SAP NetWeaver (Internet Graphics Service) | tracked |
| CVE-2026-109793 | SAP NetWeaver Application Server ABAP (Internet Communication Manager) and SAP Web Dispatcher | tracked |
| CVE-2026-109806 | SAP NetWeaver (Internet Graphics Service) | tracked |
| CVE-2026-120014 | SAP Web Dispatcher and Internet Communication Manager | tracked |
| CVE-2026-76970 | SAP NetWeaver and ABAP Platform | tracked |
| CVE-2026-120009 | SAP ABAP Developer Tools (AMDP Data Preview) | context only |
| CVE-2026-120010 | SAP NetWeaver Application Server (SAP Message Server) | context only |
| CVE-2026-120015 | SAP Host Agent | context only |
| CVE-2026-76966 | SAP NetWeaver and ABAP Platform | context only |

## CVE-2026-109795

SAP NetWeaver contains a critical vulnerability where remote-enabled functionality lacks proper authorization checks and input validation. A low-privileged attacker can leverage this flaw to inject and execute arbitrary code, potentially leading to full compromise of system confidentiality, integrity, and availability.

Affected products:
- NetWeaver

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-109795








Related in this roundup: [CVE-2026-109806](#cve-2026-109806), [CVE-2026-109807](#cve-2026-109807), [CVE-2026-120008](#cve-2026-120008).

## CVE-2026-109798

SAP BusinessObjects Business Intelligence Platform (Web Intelligence) fails to properly restrict external entity resolution during the processing of OLAP connection requests. This vulnerability allows an authenticated attacker to perform XML External Entity (XXE) attacks, leading to unauthorized access to sensitive files on the server and potential reach into internal systems that are otherwise restricted.

Affected products:
- BusinessObjects Business Intelligence Platform

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-109798

## CVE-2026-109803

SAP NetWeaver Knowledge Management (XML Forms) is vulnerable to a flaw where XSL transformations are not sufficiently restricted. An authenticated user can trigger an unauthorized XSL transformation, potentially resulting in remote code execution within the application context, impacting confidentiality, integrity, and availability.

Affected products:
- NetWeaver Knowledge Management

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-109803

## CVE-2026-120017

The SAML2 Service Provider in NetWeaver AS ABAP and ABAP Platform insufficiently verifies authentication assertions under certain configurations. An unauthenticated attacker could impersonate users, including privileged accounts. This is the configured SAML2 Service Provider scope, not a claim that every AS ABAP authentication path is affected. Follow SAP Security Note3849308 for applicability and remediation.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-120017

## CVE-2026-76964

SAP NetWeaver Application Server ABAP contains a vulnerability where insufficient validation of network input allows an unauthenticated attacker to trigger memory corruption. This flaw can lead to remote code execution and full system compromise, affecting the confidentiality, integrity, and availability of the SAP environment.

Affected products:
- NetWeaver Application Server ABAP

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-76964


















Related in this roundup: [CVE-2026-76965](#cve-2026-76965), [CVE-2026-109793](#cve-2026-109793), [CVE-2026-109794](#cve-2026-109794).

## CVE-2026-76965

SAP NetWeaver Application Server ABAP and ABAP Platform contain an authorization bypass vulnerability allowing low-privileged authenticated users to execute arbitrary operating system commands. The lack of proper authorization checks for internal functionality facilitates remote code execution (RCE) with high impact on confidentiality, integrity, and availability.

Affected products:
- NetWeaver Application Server ABAP
- ABAP Platform

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-76965


















Related in this roundup: [CVE-2026-76964](#cve-2026-76964), [CVE-2026-109793](#cve-2026-109793), [CVE-2026-109794](#cve-2026-109794).

## CVE-2026-89103

SAP Gateway contains a vulnerability where the default Access Control List (ACL) is configured with excessive privileges. This allows an unauthenticated attacker with network access to be miscategorized as an internal application server, potentially enabling unauthorized actions that compromise the confidentiality, integrity, and availability of the SAP environment.

Affected products:
- SAP Gateway

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-89103

## CVE-2026-89119

SAP Web Dispatcher and SAP NetWeaver Application Server ABAP are vulnerable to a Cross-Site Request Forgery (CSRF) attack due to insufficient request validation within administrative functionality. An unauthenticated attacker can deceive an authenticated administrator into executing malicious actions by clicking a crafted link, potentially resulting in full system compromise.

Affected products:
- Web Dispatcher
- NetWeaver Application Server ABAP

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-89119















Related in this roundup: [CVE-2026-89126](#cve-2026-89126), [CVE-2026-109800](#cve-2026-109800).

## CVE-2026-89126

SAP Web Dispatcher contains a vulnerability where insufficient validation of network input leads to a memory corruption condition. An unauthenticated attacker can exploit this via specially crafted network traffic to achieve remote code execution, resulting in full system compromise.

Affected products:
- Web Dispatcher

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-89126















Related in this roundup: [CVE-2026-89119](#cve-2026-89119), [CVE-2026-109800](#cve-2026-109800).

## CVE-2026-109793

SAP NetWeaver Application Server ABAP and SAP Web Dispatcher contain a vulnerability where insufficient validation of inbound header values allows an unauthenticated attacker to trigger a denial-of-service condition, impacting system availability.

Affected products:
- NetWeaver Application Server ABAP
- SAP Web Dispatcher

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-109793














Related in this roundup: [CVE-2026-76964](#cve-2026-76964), [CVE-2026-76965](#cve-2026-76965), [CVE-2026-109794](#cve-2026-109794).

## CVE-2026-109794

SAP NetWeaver Application Server ABAP, ABAP Platform, and SAP Web Dispatcher are vulnerable to a resource exhaustion flaw due to improper handling of specific requests. An unauthenticated attacker can exploit this via specially crafted requests to trigger excessive resource consumption, leading to a denial-of-service condition affecting the availability of the application.

Affected products:
- NetWeaver Application Server ABAP
- ABAP Platform
- SAP Web Dispatcher

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-109794













Related in this roundup: [CVE-2026-76964](#cve-2026-76964), [CVE-2026-76965](#cve-2026-76965), [CVE-2026-109793](#cve-2026-109793).

## CVE-2026-109797

The SAP 'astonish' platform is vulnerable to an authentication-related cross-tenant container access flaw within its legacy Incus sandbox-management API. An authenticated user can leverage improper tenant isolation to list, proxy, or delete containers belonging to other teams. The vulnerability is restricted to the legacy Incus backend and does not impact Kubernetes or OpenShell deployment environments.

Affected products:
- astonish

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-109797

## CVE-2026-109799

The SAP Cloud SDK for Python contains a vulnerability in the IASContextProvider component where cryptographic signatures of IAS JWTs in the Authorization header are not verified. This allows a remote attacker to submit a self-signed JWT, enabling identity spoofing for specific tenants or users, which subsequently propagates to downstream components including telemetry, logging, audit services, and tenant routing systems.

Affected products:
- Cloud SDK for Python

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-109799

## CVE-2026-109800

SAP Web Dispatcher is vulnerable to a memory corruption flaw due to insufficient input validation. An authenticated non-administrative user can trigger a process termination, resulting in a denial-of-service condition for the Web Dispatcher and all downstream backend systems.

Affected products:
- Web Dispatcher

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-109800










Related in this roundup: [CVE-2026-89119](#cve-2026-89119), [CVE-2026-89126](#cve-2026-89126).

## CVE-2026-109804

SAP Message Server is vulnerable to a flaw where improper handling of malformed requests allows an unauthenticated attacker to retrieve sensitive information, resulting in a high impact on confidentiality.

Affected products:
- Message Server

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-109804

## CVE-2026-109806

SAP NetWeaver Internet Graphics Service (IGS) contains an integer overflow vulnerability due to insufficient input validation. An unauthenticated remote attacker can exploit this by sending specially crafted malformed image data to trigger a crash of the worker process, resulting in a denial-of-service (DoS) condition.

Affected products:
- NetWeaver

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-109806








Related in this roundup: [CVE-2026-109795](#cve-2026-109795), [CVE-2026-109807](#cve-2026-109807), [CVE-2026-120008](#cve-2026-120008).

## CVE-2026-109807

SAP NetWeaver Internet Graphics Service (IGS) contains a vulnerability where insufficient input validation allows an unauthenticated remote attacker to trigger a crash of the worker process. The attack results in a denial-of-service condition by causing the process to read beyond its declared memory bounds, leading to repeated service termination.

Affected products:
- NetWeaver

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-109807







Related in this roundup: [CVE-2026-109795](#cve-2026-109795), [CVE-2026-109806](#cve-2026-109806), [CVE-2026-120008](#cve-2026-120008).

## CVE-2026-120008

SAP NetWeaver Internet Graphics Service (IGS) contains a vulnerability where insufficient input validation allows an unauthenticated remote attacker to trigger an out-of-bounds memory write. This can lead to memory corruption and repeated process crashes, causing a denial-of-service condition affecting system availability.

Affected products:
- NetWeaver

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-120008






Related in this roundup: [CVE-2026-109795](#cve-2026-109795), [CVE-2026-109806](#cve-2026-109806), [CVE-2026-109807](#cve-2026-109807).

## CVE-2026-120009

ABAP Developer Tools AMDP Data Preview has insufficient input/authorization checks. A highly privileged attacker could obtain code execution and potentially compromise confidentiality, integrity and availability. Apply the specific SAP fix for the affected component/release. This is retained contextual scope outside this owner's structured risk set.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-120009

## CVE-2026-120010

SAP Message Server in NetWeaver Application Server has an HTTP-request memory-allocation defect. An unauthenticated attacker could cause heap overflow, component abort and unavailability until framework restart. The CNA identifies availability impact, with confidentiality and integrity unaffected. This is contextual scope outside this owner's structured risk set.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-120010

## CVE-2026-120014

SAP HANA XSA Web Dispatcher contains a vulnerability involving insufficient request validation in administrative functionality. An unauthenticated attacker can leverage this via a Cross-Site Request Forgery (CSRF) style attack by tricking an authenticated administrator into clicking a malicious link, potentially leading to unauthorized actions within the administrative session.

Affected products:
- HANA XSA Web Dispatcher

Source: https://nvd.nist.gov/vuln/detail/CVE-2026-120014

## CVE-2026-120015

SAP Host Agent insufficiently validates inputs. Under the vendor-described conditions, a low-privileged attacker could influence a component to load a file under a privileged account, potentially enabling persistent code execution. This is potential impact, not an observed intrusion, and remains contextual scope outside this owner's structured risk set.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-120015

## CVE-2026-76966

RFC protocol-validation errors in the SAP Kernel used by Application Server ABAP could allow unauthenticated requests to cause memory corruption. The CNA identifies high confidentiality/integrity and low availability impact. Follow the applicable SAP component/version note. This remains contextual scope outside this owner's structured risk set.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-76966

## CVE-2026-76970

Application Server ABAP in SAP NetWeaver and ABAP Platform has a parsing-related memory-corruption issue. Unauthenticated requests can cause process crashes/restarts and sustained denial of service; the CNA identifies availability impact, with confidentiality and integrity unaffected. Follow SAP Security Note3792915 for the installed kernel/component release.

Primary record: https://www.cve.org/CVERecord?id=CVE-2026-76970

## Recommendation

Consult and apply the SAP Security Note linked by each listed CVE for the installed product and release. Follow that note's prerequisites, patch instructions and required manual steps, then verify the resulting component patch level against the note. Treat each product and CVE separately; no single fixed version is asserted for this multi-product roundup. The CNA records identify these note IDs: 3834842, 3799117, 3809153, 3849308, 3778530, 3792735, 3798345, 3804858, 3778556, 3803832, 3805681, 3808552, 3809934, 3809953, 3808627, 3792915.
