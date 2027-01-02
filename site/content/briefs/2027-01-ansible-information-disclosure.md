---
brief_id: brief-2027-01-02-ansible-information-disclosure
event_id: brief-2027-01-02-ansible-information-disclosure
revision: 2
activity_at: "2027-01-02T11:04:44Z"
revision_history:
  - revision: 2
    at: "2027-01-02T11:04:44Z"
    checksum: sha256:f95c5b4bbfa5b9ea4091f4618a6032fe9f7035ce264002fda856ddf4b4073edf
    summary: added coverage for Ansible
    changed_fields:
      - action_plan
      - lastmod
      - references
      - severity
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2023-2482
title: 'Red Hat Ansible and Ansible Tower: Information disclosure vulnerability'
slug: 2027-01-ansible-information-disclosure
description: A local vulnerability in Ansible and Ansible Tower allows an attacker to disclose sensitive information.
date: "2027-01-02T08:37:18Z"
lastmod: "2027-01-02T11:04:06Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Validated against source text constraints.
vendors:
  - Red Hat
products:
  - Ansible
  - Ansible Tower
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2023-2473
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2023-2482
action_plan:
  priority: elevated
  immediate_actions:
    - action: Inventory all systems running Ansible and prepare to apply vendor patches once released.
      evidence: An authenticated remote attacker can exploit multiple vulnerabilities in Ansible to execute arbitrary code.
  mitigation_plan:
    - priority: short_term
      action: Inventory all installations of Ansible and Ansible Tower to prepare for vendor patch deployment.
      addresses: Ansible and Ansible Tower information disclosure vulnerability
      evidence: Ein lokaler Angreifer kann eine Schwachstelle in Ansible und Ansible Tower ausnutzen, um Informationen offenzulegen.
    - priority: short_term
      action: Apply official updates for Ansible provided by Red Hat as soon as available.
      addresses: Ansible arbitrary code execution vulnerabilities
updates:
  - at: "2027-01-02T11:04:06Z"
    level: L2
    summary: added coverage for Ansible
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2023-2482
---

## Overview

A local vulnerability has been identified in Ansible and Ansible Tower that allows a local attacker to exploit the flaw and gain unauthorized access to sensitive information.

## Recommendation

Inventory all systems running Ansible and Ansible Tower. Review vendor security advisories from Red Hat for available patches or updates to address this information disclosure flaw.
