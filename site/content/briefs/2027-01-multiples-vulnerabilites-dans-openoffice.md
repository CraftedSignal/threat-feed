---
brief_id: brief-2027-01-02-multiples-vulnerabilites-dans-openoffice
event_id: brief-2027-01-02-multiples-vulnerabilites-dans-openoffice
revision: 1
activity_at: "2027-01-02T02:40:18Z"
title: 'Apache OpenOffice: Multiple vulnerabilities (CVE-2026-90625, CVE-2026-90638)'
slug: 2027-01-multiples-vulnerabilites-dans-openoffice
description: Multiple vulnerabilities have been discovered in Apache OpenOffice versions through 4.1.16, tracked as CVE-2026-90625 and CVE-2026-90638, allowing an attacker to cause arbitrary file creation and remote denial of service.
date: "2027-01-02T02:40:18Z"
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
product_versions:
  - product: Apache OpenOffice
    range: <= 4.1.16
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
  gaps:
    - Lack of endpoint telemetry for crafted database files or malicious CFF fonts triggering the specific flaws
---

## Overview

CERT-FR and the CVE Program have disclosed two vulnerabilities affecting Apache OpenOffice versions through 4.1.16. CVE-2026-90625 involves missing control over program settings in the HSQLDB module, which allows a crafted database file to create arbitrary files with arbitrary contents. CVE-2026-90638 involves uncontrolled memory access in the PDF export code, allowing a crafted CFF font to trigger an out-of-bounds write that leads to a program crash or memory corruption.

## Impact

- Data integrity compromise via arbitrary file creation (CVE-2026-90625)
- Remote denial of service and memory corruption via program crash (CVE-2026-90638)

## Recommendation

- Upgrade Apache OpenOffice to version 4.1.17 or later to address CVE-2026-90625 and CVE-2026-90638.
- Inventory systems across the organization running Apache OpenOffice versions through 4.1.16.
