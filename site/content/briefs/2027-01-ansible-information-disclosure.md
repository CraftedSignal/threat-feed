---
brief_id: brief-2027-01-02-ansible-information-disclosure
event_id: brief-2027-01-02-ansible-information-disclosure
revision: 3
activity_at: "2027-01-02T12:12:05Z"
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
  - revision: 3
    at: "2027-01-02T12:12:05Z"
    checksum: sha256:5ea1454e2bdb49325f2f3b96812e3e6316b117f9b8b66fb77b94d9cb2eeca642
    summary: added coverage for Ansible
    changed_fields:
      - action_plan
      - lastmod
      - references
      - updates
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2024-3597
title: 'Red Hat Ansible and Ansible Tower: Information disclosure vulnerability'
slug: 2027-01-ansible-information-disclosure
description: A local vulnerability in Ansible and Ansible Tower allows an attacker to disclose sensitive information.
date: "2027-01-02T08:37:18Z"
lastmod: "2027-01-02T12:11:27Z"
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
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2024-3597
action_plan:
  priority: elevated
  owners:
    - Security Operations
    - Vulnerability Management
  immediate_actions:
    - action: Inventory all systems running Ansible and prepare to apply vendor patches once released.
      evidence: An authenticated remote attacker can exploit multiple vulnerabilities in Ansible to execute arbitrary code.
    - action: Inventory all installations and deployments of Red Hat Ansible across the organization.
      owner: Vulnerability Management
      evidence: Source advisory states a vulnerability affects Ansible.
    - action: Monitor vendor security advisories from Red Hat for official patch releases addressing the advisory WID-SEC-2024-3597.
      owner: Security Operations
      evidence: Advisory WID-SEC-2024-3597 lacks patch version details.
  mitigation_plan:
    - priority: short_term
      action: Inventory all installations of Ansible and Ansible Tower to prepare for vendor patch deployment.
      addresses: Ansible and Ansible Tower information disclosure vulnerability
      evidence: Ein lokaler Angreifer kann eine Schwachstelle in Ansible und Ansible Tower ausnutzen, um Informationen offenzulegen.
    - priority: short_term
      action: Apply official updates for Ansible provided by Red Hat as soon as available.
      addresses: Ansible arbitrary code execution vulnerabilities
    - priority: medium_term
      action: Apply official updates or patches for Ansible as soon as published by Red Hat.
      owner: IT Operations
      addresses: Red Hat Ansible information disclosure vulnerability
      evidence: Source advisory indicates a vulnerability exists in Ansible.
updates:
  - at: "2027-01-02T11:04:06Z"
    level: L2
    summary: added coverage for Ansible
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2023-2482
  - at: "2027-01-02T12:11:27Z"
    level: L1
    summary: added coverage for Ansible
    sources:
      - bsi
    source_urls:
      - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2024-3597
---

## Overview

A local vulnerability has been identified in Ansible and Ansible Tower that allows a local attacker to exploit the flaw and gain unauthorized access to sensitive information.

## Recommendation

Inventory all systems running Ansible and Ansible Tower. Review vendor security advisories from Red Hat for available patches or updates to address this information disclosure flaw.
