---
brief_id: brief-2026-12-02-ansible-info-disclosure
event_id: brief-2026-12-02-ansible-info-disclosure
revision: 1
activity_at: "2026-12-02T11:22:07Z"
title: 'Red Hat Ansible: Information disclosure vulnerability'
slug: 2026-12-ansible-info-disclosure
description: A vulnerability in the Ansible automation framework allows a remote, authenticated attacker to perform information disclosure.
date: "2026-12-02T11:22:07Z"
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
  validation_status: Information provided is high-level; verification of specific patch versions requires consulting Red Hat product security pages
vendors:
  - Red Hat
products:
  - Ansible
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2024-3587
action_plan:
  priority: elevated
  owners:
    - IT Operations
  immediate_actions:
    - action: Inventory all Ansible deployments and review vendor security advisories for patch availability
      owner: IT Operations
      due: 48h
      evidence: Source confirms information disclosure risk requiring mitigation
  enrichment_needed:
    - item: Specific affected product versions and CVE identifiers
      owner: CTI
      reason: The source report lacks specific versioning and CVE identifiers required to scope the impact
      evidence: Source lists only generic Ansible product
---

## Overview

The BSI (German Federal Office for Information Security) reports an information disclosure vulnerability in the Ansible automation framework. An attacker must be authenticated to the target environment to exploit this flaw.

## Impact

Successful exploitation allows a remote, authenticated attacker to gain unauthorized access to sensitive information.

## Recommendation

Organizations using Ansible should review the official Red Hat security advisories to identify affected product versions and apply the recommended patches or updates provided by the vendor when available.
