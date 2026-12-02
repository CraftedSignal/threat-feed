---
brief_id: brief-2026-12-02-red-hat-advisories
event_id: brief-2026-12-02-red-hat-advisories
revision: 1
activity_at: "2026-12-02T20:20:19Z"
title: 'Red Hat: Multiple Security Updates'
slug: 2026-12-red-hat-advisories
description: The Canadian Centre for Cyber Security (CCCS) has issued an advisory regarding unspecified vulnerabilities affecting a broad range of Red Hat products, and advises administrators to monitor official update channels.
date: "2026-12-02T20:20:19Z"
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
  validation_status: Content verified against CCCS advisory AV26-1214.
tags:
  - informational
  - product-news
vendors:
  - Red Hat
products:
  - keycloak-services
  - Red Hat Build of Keycloak (all versions)
  - Red Hat Enterprise Linux 10 (all versions)
  - Red Hat Enterprise Linux 6 (all versions)
  - Red Hat Enterprise Linux 7 (all versions)
  - Red Hat Enterprise Linux 8 (all versions)
  - Red Hat Enterprise Linux 9 (all versions)
  - Red Hat Hardened Images (all versions)
  - Red Hat OpenShift Container Platform 4 (all versions)
  - Red Hat OpenShift Container Platform 5 (all versions)
  - Red Hat Single Sign-On 7 (all versions)
product_versions:
  - product: keycloak-services
    range: <= 26.8.1
affected_os:
  - Red Hat Enterprise Linux 10
  - Red Hat Enterprise Linux 6
  - Red Hat Enterprise Linux 7
  - Red Hat Enterprise Linux 8
  - Red Hat Enterprise Linux 9
references:
  - https://cyber.gc.ca/en/alerts-advisories/red-hat-security-advisory-av26-1214
  - https://access.redhat.com/security/security-updates/security-advisories
action_plan:
  priority: elevated
  owners:
    - IT Operations
  immediate_actions:
    - action: Inventory all affected Red Hat product instances across the enterprise.
      owner: IT Operations
      due: 48h
      evidence: Advisory warns that multiple products and all versions are affected.
  enrichment_needed:
    - item: CVE identifiers for the affected products
      owner: CTI
      reason: The advisory lists products and versions but does not map them to specific vulnerabilities or CVEs.
      evidence: Source only lists product families.
---

## Overview

The Canadian Centre for Cyber Security (CCCS) has issued an advisory (AV26-1214) regarding unspecified vulnerabilities affecting multiple Red Hat products. The advisory notes that vulnerabilities exist across a wide range of versions for Red Hat Enterprise Linux, OpenShift, and Keycloak-based services. Specific technical details, CVE identifiers, and impact assessments remain undisclosed in the current notice, with the Cyber Centre referring administrators to the official Red Hat security portal for updates and mitigation steps.

## Recommendation

- Regularly monitor the [Red Hat Security Advisories](https://access.redhat.com/security/security-updates/security-advisories) page for specific CVE notices and available patch releases.
- Inventory all Red Hat Enterprise Linux (all versions), OpenShift Container Platform (4 and 5), and Keycloak-based services within the environment.
- Ensure automated update processes are prepared to ingest security patches for the identified product families as they are released by Red Hat.
