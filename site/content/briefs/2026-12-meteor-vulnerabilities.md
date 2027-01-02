---
brief_id: brief-2026-12-31-meteor-vulnerabilities
event_id: brief-2026-12-31-meteor-vulnerabilities
revision: 2
activity_at: "2026-12-31T18:13:10Z"
revision_history:
  - revision: 2
    at: "2027-01-02T13:52:03Z"
    checksum: sha256:2665bd37e24847b193813ff8dc3620b1758c674000322a9aed31ee23bca94041
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: Multiple Vulnerabilities in Meteor
slug: 2026-12-meteor-vulnerabilities
description: Meteor contains prototype pollution and NoSQL injection vulnerabilities, potentially allowing account takeover by unauthenticated attackers.
date: "2026-12-31T18:13:10Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:meteor:meteor:*:*:*:*:*:*:*:*
vendors:
  - meteor
products:
  - meteor
cves:
  - id: CVE-2026-162163
    epss: 0.01212
    kev_status: "false"
  - id: CVE-2026-162164
    cvss: 9.1
    epss: 0.00885
    kev_status: "false"
references:
  - https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1758/
  - https://cve.org/CVERecord?id=CVE-2026-162163
  - https://cve.org/CVERecord?id=CVE-2026-162164
---

## Overview
Multiple vulnerabilities have been identified in the Meteor framework, which may allow unauthenticated remote attackers to perform account takeovers.

## Vulnerabilities
- **CVE-2026-162163**: A prototype pollution vulnerability in the EJSON $escape decoder bypasses restricted collection ID selector checks. Unauthenticated DDP clients can send __proto__ selectors to /users/updateAsync and use differing responses as a Boolean oracle to recover password-reset tokens and TOTP secrets. Affected versions include: Meteor before 3.3.4, 3.4 before 3.4.3, and 3.5 before 3.5.4.
- **CVE-2026-162164**: A NoSQL injection vulnerability in the accounts-passwordless requestLoginTokenForUser DDP method allows unauthenticated attackers to inject MongoDB queries via an object-valued selector.id. Attackers can submit $expr predicates over private account fields and use differing 500 and 403 error responses as a Boolean oracle to recover password-reset tokens and TOTP secrets. Affected versions include: Meteor before 3.4.4 and 3.5 before 3.5.5.

## Impact
Successful exploitation allows for account takeover. Both vulnerabilities are rated as Critical (CVSS 9.3/9.1).

## Recommendation
Administrators should upgrade to the following versions to remediate the vulnerabilities:
- For CVE-2026-162163: Upgrade to 3.3.4 or later, 3.4.3 or later, or 3.5.4 or later.
- For CVE-2026-162164: Upgrade to 3.4.4 or later, or 3.5.5 or later.
