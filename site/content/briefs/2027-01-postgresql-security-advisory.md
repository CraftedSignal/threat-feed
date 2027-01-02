---
brief_id: brief-2027-01-02-postgresql-security-advisory
event_id: brief-2027-01-02-postgresql-security-advisory
revision: 1
activity_at: "2027-01-02T07:24:34Z"
title: 'PostgreSQL: Memory corruption and crashes in psqlODBC driver'
slug: 2027-01-postgresql-security-advisory
description: PostgreSQL has highlighted vulnerabilities in the psqlODBC driver prior to or equal to version 18.00.0006 involving memory corruption and crashes when the driver rewrites statements for cursors and escapes.
date: "2027-01-02T07:24:34Z"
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
  validation_status: All fields align directly with the provided CCCS advisory text.
tags:
  - vulnerability
  - database
  - memory-corruption
vendors:
  - PostgreSQL
products:
  - psqlODBC
product_versions:
  - product: psqlODBC
    range: <= 18.00.0006
references:
  - https://cyber.gc.ca/en/alerts-advisories/postgresql-security-advisory-av26-1211
  - https://github.com/postgresql-interfaces/psqlodbc/security/advisories/GHSA-pw7w-x92p-r3q2
  - https://github.com/postgresql-interfaces/psqlodbc/security/advisories
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - CTI
  immediate_actions:
    - action: Inventory all systems and database connectors utilizing psqlODBC version 18.00.0006 or earlier.
      owner: IT Operations
      due: 48h
      evidence: 'As of November 25, 2026, PostgreSQL is affected by vulnerabilities in the following product: psqlODBC Prior to or equal to 18.00.0006'
  enrichment_needed:
    - item: Upstream GitHub security advisory details for GHSA-pw7w-x92p-r3q2
      owner: CTI
      reason: Identify the exact fixed version number once published by the vendor.
      evidence: https://github.com/postgresql-interfaces/psqlodbc/security/advisories/GHSA-pw7w-x92p-r3q2
  mitigation_plan:
    - priority: medium_term
      action: Apply updates to psqlODBC as soon as fixed releases are made available by the vendor.
      owner: IT Operations
      addresses: psqlODBC (<= 18.00.0006)
      evidence: The Cyber Centre encourages users and administrators to review the provided web links and apply any necessary updates as they become available.
  gaps:
    - Lack of specific fixed version strings in the initial CCCS notice.
---

## Overview

As of November 25, 2026, the Canadian Centre for Cyber Security published an advisory regarding vulnerabilities in PostgreSQL psqlODBC version 18.00.0006 and prior. The issues involve memory corruption and application crashes occurring when the driver rewrites statements for cursors and escapes. No specific CVE identifiers or active exploitation details were provided in the advisory.

## Recommendation

Review the vendor advisories and monitor for official updates or patches from PostgreSQL for the affected psqlODBC driver versions. Inventory systems utilizing psqlODBC (<= 18.00.0006) to prepare for upcoming updates.
