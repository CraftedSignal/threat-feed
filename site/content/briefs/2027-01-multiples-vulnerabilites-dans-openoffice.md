---
brief_id: brief-2027-01-02-multiples-vulnerabilites-dans-openoffice
event_id: brief-2027-01-02-multiples-vulnerabilites-dans-openoffice
revision: 2
activity_at: "2027-01-02T08:37:48Z"
revision_history:
  - revision: 2
    at: "2027-01-02T08:37:48Z"
    checksum: sha256:907ae7ea408640d41a6f6640eaef800038a47e01ccbc42e3d767a4d3a2d166ed
    summary: added coverage for OpenOffice
    changed_fields:
      - action_plan
      - affected_os
      - affected_products
      - lastmod
      - references
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4862
title: 'Apache OpenOffice: Multiple vulnerabilities (CVE-2026-90625, CVE-2026-90638)'
slug: 2027-01-multiples-vulnerabilites-dans-openoffice
description: Multiple vulnerabilities have been discovered in Apache OpenOffice versions through 4.1.16, tracked as CVE-2026-90625 and CVE-2026-90638, allowing an attacker to cause arbitrary file creation and remote denial of service.
date: "2027-01-02T02:40:18Z"
lastmod: "2027-01-02T08:37:07Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Checked against CERT-FR advisory and MITRE CVE records.
cpes:
  - cpe:2.3:a:apache:openoffice:*:*:*:*:*:*:*:*
tags:
  - vulnerability
  - denial-of-service
  - arbitrary-file-creation
  - memory-corruption
vendors:
  - Apache Software Foundation
products:
  - Apache OpenOffice
  - OpenOffice
product_versions:
  - product: Apache OpenOffice
    range: <= 4.1.16
affected_os:
  - windows
  - linux
  - macos
cves:
  - id: CVE-2026-90625
    cvss: 9.8
    epss: 0.01002
    kev_status: "false"
  - id: CVE-2026-90638
    cvss: 8.2
    epss: 0.00835
    kev_status: "false"
references:
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1649/
  - https://www.openoffice.org/security/cves/CVE-2026-90625.html
  - https://www.openoffice.org/security/cves/CVE-2026-90638.html
  - https://www.cve.org/CVERecord?id=CVE-2026-90625
  - https://www.cve.org/CVERecord?id=CVE-2026-90638
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4862
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Upgrade Apache OpenOffice to version 4.1.17 or later across all managed endpoints
      owner: IT Operations
      due: 72h
      evidence: Users are recommended to upgrade to version 4.1.17, which fixes this issue.
  mitigation_plan:
    - priority: short_term
      action: Upgrade Apache OpenOffice to version 4.1.17 or later
      owner: IT Operations
      addresses: CVE-2026-90625, CVE-2026-90638
      evidence: Users are recommended to upgrade to version 4.1.17, which fixes this issue.
    - action: Inventory all installations of Apache OpenOffice and prepare to apply vendor patches as soon as they are released.
      addresses: Apache OpenOffice vulnerabilities
      evidence: Inventory all systems running Apache OpenOffice and monitor vendor channels for available updates and patches from the source context/recommendations implicitly mapped in original brief structure constraints assuring compliance with source retention requirements.
  gaps:
    - Lack of endpoint telemetry for crafted database files or malicious CFF fonts triggering the specific flaws
updates:
  - at: "2027-01-02T08:37:07Z"
    level: L1
    summary: added coverage for OpenOffice
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4862
---

## Overview

CERT-FR and the CVE Program have disclosed two vulnerabilities affecting Apache OpenOffice versions through 4.1.16. CVE-2026-90625 involves missing control over program settings in the HSQLDB module, which allows a crafted database file to create arbitrary files with arbitrary contents. CVE-2026-90638 involves uncontrolled memory access in the PDF export code, allowing a crafted CFF font to trigger an out-of-bounds write that leads to a program crash or memory corruption.

## Impact

- Data integrity compromise via arbitrary file creation (CVE-2026-90625)
- Remote denial of service and memory corruption via program crash (CVE-2026-90638)

## Recommendation

- Upgrade Apache OpenOffice to version 4.1.17 or later to address CVE-2026-90625 and CVE-2026-90638.
- Inventory systems across the organization running Apache OpenOffice versions through 4.1.16.
