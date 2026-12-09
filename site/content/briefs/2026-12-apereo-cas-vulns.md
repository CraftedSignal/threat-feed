---
brief_id: brief-2026-12-09-apereo-cas-vulns
event_id: brief-2026-12-09-apereo-cas-vulns
revision: 1
activity_at: "2026-12-09T02:58:17Z"
title: 'Apereo CAS: Multiple vulnerabilities'
slug: 2026-12-apereo-cas-vulns
description: Multiple unspecified vulnerabilities have been identified in Apereo CAS versions 7.3.x prior to 7.3.9 and 8.x prior to 8.0.5.
date: "2026-12-09T02:58:17Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: A
  credibility: "1"
  rating: A1
  likelihood: roughly even chance
qa_status:
  verdict: pass
vendors:
  - Apereo
products:
  - CAS (7.3.x prior to 7.3.9, 8.x prior to 8.0.5)
references:
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1685/
  - https://apereo.github.io/2026/12/04/vuln/
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Security Operations
  immediate_actions:
    - action: Upgrade Apereo CAS to 7.3.9 or 8.0.5 or later
      owner: IT Operations
      due: 48h
      evidence: Vendor advisory issued 2026-12-04
  mitigation_plan:
    - priority: immediate
      action: Patch affected CAS deployments to the specified versions
      owner: IT Operations
      addresses: Multiple unspecified vulnerabilities in CAS
      evidence: CERT-FR advisory CERTFR-2026-AVI-1685
---

## Overview

The French national agency for information systems security (ANSSI) has published an advisory regarding multiple vulnerabilities in Apereo CAS. The vendor, Apereo, has not specified the nature of these security issues or the resulting impact. Users are advised to review the vendor's security bulletin for patching instructions.

## Recommendation

* Inventory all instances of Apereo CAS within the organization.
* Upgrade Apereo CAS instances to the latest available versions, ensuring versions 7.3.9 or 8.0.5 are applied as the minimum fix level.
* Monitor the Apereo security advisory page for additional disclosure details as they become available.
