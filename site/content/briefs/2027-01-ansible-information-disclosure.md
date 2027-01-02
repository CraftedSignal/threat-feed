---
brief_id: brief-2027-01-02-ansible-information-disclosure
event_id: brief-2027-01-02-ansible-information-disclosure
revision: 1
activity_at: "2027-01-02T08:37:18Z"
title: 'Red Hat Ansible and Ansible Tower: Information disclosure vulnerability'
slug: 2027-01-ansible-information-disclosure
description: A local vulnerability in Ansible and Ansible Tower allows an attacker to disclose sensitive information.
date: "2027-01-02T08:37:18Z"
type: advisory
types:
  - advisory
severities:
  - medium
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
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: short_term
      action: Inventory all installations of Ansible and Ansible Tower to prepare for vendor patch deployment.
      addresses: Ansible and Ansible Tower information disclosure vulnerability
      evidence: Ein lokaler Angreifer kann eine Schwachstelle in Ansible und Ansible Tower ausnutzen, um Informationen offenzulegen.
---

## Overview

A local vulnerability has been identified in Ansible and Ansible Tower that allows a local attacker to exploit the flaw and gain unauthorized access to sensitive information.

## Recommendation

Inventory all systems running Ansible and Ansible Tower. Review vendor security advisories from Red Hat for available patches or updates to address this information disclosure flaw.
