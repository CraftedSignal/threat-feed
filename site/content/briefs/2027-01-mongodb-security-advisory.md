---
brief_id: brief-2027-01-02-mongodb-security-advisory
event_id: brief-2027-01-02-mongodb-security-advisory
revision: 1
activity_at: "2027-01-02T03:00:20Z"
title: 'MongoDB Python Driver: Out-of-bounds read and GridFS query criteria handling'
slug: 2027-01-mongodb-security-advisory
description: MongoDB issued an advisory for the Python Driver prior to or equal to version 4.20.2 regarding an out-of-bounds read in BSON array decoding and an issue where GridFS delete_by_name and rename_by_name accept query criteria instead of a filename.
date: "2027-01-02T03:00:20Z"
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
  validation_status: Checked against CCCS advisory AV26-1261 source text
tags:
  - vulnerability
  - python
  - database
  - advisory
vendors:
  - MongoDB
products:
  - Python Driver
product_versions:
  - product: Python Driver
    range: <= 4.20.2
references:
  - https://cyber.gc.ca/en/alerts-advisories/mongodb-security-advisory-av26-1261
  - https://jira.mongodb.org/browse/PYTHON-6256
  - https://github.com/mongodb/mongo-python-driver/security/advisories/GHSA-h32m-hh92-jhj8
  - https://www.mongodb.com/resources/products/alerts
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Application Security
  immediate_actions:
    - action: Inventory applications and services utilizing MongoDB Python Driver versions prior to or equal to 4.20.2
      owner: Application Security
      due: 24h
      evidence: 'MongoDB is affected by a vulnerability in the following product: Python Driver Prior to or equal to 4.20.2'
  enrichment_needed:
    - item: Fixed release versions for PYTHON-6256 and GHSA-h32m-hh92-jhj8
      owner: IT Operations
      reason: Source advisory does not list the specific fixed release version numbers
      evidence: Advisory states to apply updates as they become available without listing version numbers
  mitigation_plan:
    - priority: short_term
      action: Upgrade MongoDB Python Driver to the latest patched release once available
      owner: IT Operations
      addresses: Python Driver (<= 4.20.2)
      evidence: The Cyber Centre encourages users and administrators to review the provided web links and apply any necessary updates as they become available.
  gaps:
    - Lack of explicit fixed version numbers in the source advisory
---

## Overview

On December 11, 2026, the Canadian Centre for Cyber Security published an advisory regarding MongoDB Python Driver versions prior to or equal to 4.20.2. The advisory highlights two security issues tracked in vendor references: an out-of-bounds read in BSON array decoding (PYTHON-6256) and an issue where GridFS delete_by_name and rename_by_name accept query criteria in place of a filename (PYTHON-6160 / GHSA-h32m-hh92-jhj8). Administrators are encouraged to review the provided web links and apply updates as they become available.

## Recommendation

- Review applications utilizing MongoDB Python Driver versions prior to or equal to 4.20.2.
- Monitor MongoDB security advisories and repository updates for patched versions addressing PYTHON-6256 and GHSA-h32m-hh92-jhj8.
- Update the MongoDB Python Driver once patches or newer releases are available from MongoDB.
