---
brief_id: brief-2026-12-03-shibboleth-vulnerabilities
event_id: brief-2026-12-03-shibboleth-vulnerabilities
revision: 1
activity_at: "2026-12-03T19:59:54Z"
title: 'Shibboleth Identity Provider: Multiple security vulnerabilities'
slug: 2026-12-shibboleth-vulnerabilities
description: Multiple vulnerabilities in Shibboleth Identity Provider, including risks of arbitrary code execution, confidentiality loss, and security policy bypass, have been addressed in recent vendor advisories.
date: "2026-12-03T19:59:54Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: Content verified against ANSSI advisory and vendor references
vendors:
  - Shibboleth
products:
  - Shibboleth Identity Provider
product_versions:
  - product: Shibboleth Identity Provider
    range: < 5.3.0
references:
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1664/
  - https://shibboleth.net/community/advisories/secadv_20261202.txt
  - https://shibboleth.net/community/advisories/secadv_20261202a.txt
  - https://shibboleth.net/community/advisories/secadv_20261202b.txt
  - https://shibboleth.net/community/advisories/secadv_20261202c.txt
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  mitigation_plan:
    - priority: immediate
      action: Upgrade Shibboleth Identity Provider to version 5.3.0 or later
      owner: IT Operations
      addresses: Shibboleth Identity Provider vulnerabilities
      evidence: ANSSI Advisory CERTFR-2026-AVI-1664
---

## Overview

The French National Cybersecurity Agency (ANSSI) and the Shibboleth project have announced multiple vulnerabilities affecting the Shibboleth Identity Provider. These vulnerabilities, detailed across four separate security advisories (secadv_20261202, secadv_20261202a, secadv_20261202b, and secadv_20261202c), present risks including arbitrary code execution, unauthorized access to sensitive data (confidentiality loss), and security policy bypasses.

## Impact

Successful exploitation could allow an unauthorized attacker to execute arbitrary code on the affected server, access restricted information, or bypass established security policies. The total impact depends on the specific vulnerability exploited.

## Recommendation

- Inventory all deployments of Shibboleth Identity Provider within the environment.
- Upgrade all instances of Shibboleth Identity Provider to version 5.3.0 or later to remediate the identified vulnerabilities.
- Review the vendor security advisories linked in the documentation section to determine if specific configuration changes or additional steps are required beyond the version update.
