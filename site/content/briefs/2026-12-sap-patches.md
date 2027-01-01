---
brief_id: brief-2026-12-08-sap-patches
event_id: brief-2026-12-08-sap-patches
revision: 3
activity_at: "2026-12-08T15:53:50Z"
revision_history:
  - revision: 2
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:2af08f9017ac5f89e7055f9145aaee91c5170d5ce24ebbd645bff72c427a1d48
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
  - revision: 3
    at: "2027-01-01T13:02:42Z"
    checksum: sha256:4985c1f5e05b6a917c5c503cda99723bf5bff81f6c9c551009f81770a46e1055
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'SAP: Multiple Critical Vulnerabilities in December 2026 Patch Day'
slug: 2026-12-sap-patches
description: SAP released 38 security notes addressing 61 vulnerabilities, including multiple critical-severity flaws across Commerce Cloud, Kyma Runtime, S4CRM, HANA, and the Cloud SDK for JavaScript.
date: "2026-12-08T15:53:50Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: very likely
qa_status:
  verdict: pass
  validation_status: All CVEs and product names verified against provided source content.
tags:
  - vulnerability
  - sap
  - patch-day
vendors:
  - SAP
  - SEEBURGER
products:
  - SAP BTP Kyma Runtime (API Gateway)
  - SAP Business One
  - SAP BusinessObjects
  - SAP Cloud Connector
  - SAP Cloud SDK for JavaScript
  - SAP Cloud SDK OData Generator
  - SAP Commerce Cloud (yForms)
  - SAP Document Management System
  - SAP Gateway
  - SAP Global Trade Services
  - SAP HANA
  - SAP Human Capital Management
  - SAP IQ
  - SAP Manufacturing Integration and Intelligence
  - SAP NetWeaver
  - SAP S4CRM
  - SAP SQL Anywhere
  - SAP Web Dispatcher
  - SEEBURGER Business Integration Suite
cves:
  - id: CVE-2026-109795
    cvss: 9.9
    epss: 0.00543
    kev_status: "false"
  - id: CVE-2026-120161
    cvss: 9
    epss: 0.00729
    kev_status: "false"
  - id: CVE-2026-120164
    cvss: 10
    epss: 0.01245
    kev_status: "false"
  - id: CVE-2026-120166
    cvss: 9.6
    epss: 0.00951
    kev_status: "false"
  - id: CVE-2026-120171
    cvss: 10
    epss: 0.00665
    kev_status: "false"
  - id: CVE-2026-120172
    cvss: 9.1
    epss: 0.01166
    kev_status: "false"
  - id: CVE-2026-40477
    epss: 0.00885
    kev_status: "false"
  - id: CVE-2026-91403
    epss: 0.00422
    kev_status: "false"
references:
  - https://www.securityweek.com/sap-patches-critical-flaws-on-december-2026-patch-day/
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all SAP instances to identify versions affected by the December 2026 critical vulnerabilities.
      owner: IT Operations
      due: 24h
    - action: Deploy patches for all SAP products identified in the December 2026 bulletin.
      owner: IT Operations
      due: 72h
  mitigation_plan:
    - priority: immediate
      action: Rebuild and deploy updated Commerce Cloud instances to remediate CVE-2026-91403.
      owner: IT Operations
      addresses: CVE-2026-91403
---

## Overview

SAP announced the release of 38 new and updated security notes and advisories on December 8, 2026, resolving 61 vulnerabilities across its product suite. Eight of these issues are classified as critical, with two reaching a CVSS score of 10. SAP has reported no evidence of active exploitation for any of the identified vulnerabilities.

## Vulnerability Highlights

- **CVE-2026-120171 (CVSS 10):** A missing authorization check in SAP Commerce Cloud (yForms) that allows unauthenticated access to protected functionality when specific modules are enabled.
- **CVE-2026-120164 (CVSS 10):** An authorization bypass in SAP BTP Kyma Runtime (API Gateway) where overlapping routing configurations permit unauthenticated access to backend data.
- **CVE-2026-109795 (CVSS 9.9):** A missing authorization check flaw in S4CRM; notes updated with manual pre-implementation steps.
- **CVE-2026-40477 (CVSS 9.8):** A server-side template injection (SSTI) flaw in the third-party SEEBURGER Business Integration Suite used within SAP Global Trade Services.
- **CVE-2026-120166 (CVSS 9.6):** A code injection vulnerability in SAP Cloud SDK for JavaScript OpenAPI Generator triggered by malformed OpenAPI specifications.
- **CVE-2026-120172 (CVSS 9.1):** A memory corruption vulnerability in the SAP HANA network protocol handler.
- **CVE-2026-91403 (CVSS 9.1):** An improper certificate validation defect in Commerce Cloud affecting instances predating October 29, 2026.
- **CVE-2026-120161 (CVSS 9.0):** A memory corruption issue in SAP Web Dispatcher affecting Extended Passport Processing (EPP).

## Recommendation

- Prioritize the deployment of patches provided in the December 2026 security notes for all affected SAP products.
- For CVE-2026-91403, rebuild and deploy new application versions to consume patched services and audit ad-hoc configurations for manual trust store entries.
- Review Onapsis guidance regarding manual pre-implementation steps for CVE-2026-109795.
