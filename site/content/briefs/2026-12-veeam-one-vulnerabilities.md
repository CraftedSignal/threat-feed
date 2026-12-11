---
brief_id: brief-2026-12-04-veeam-one-vulnerabilities
event_id: brief-2026-12-04-veeam-one-vulnerabilities
revision: 1
activity_at: "2026-12-04T14:03:33Z"
title: 'Veeam ONE: Multiple vulnerabilities'
slug: 2026-12-veeam-one-vulnerabilities
description: Veeam ONE is susceptible to multiple vulnerabilities that allow a local attacker to execute arbitrary code, bypass security controls, manipulate files, perform unauthorized information disclosure, or escalate privileges.
date: "2026-12-04T14:03:33Z"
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
  validation_status: Content verified against BSI advisory.
vendors:
  - Veeam
products:
  - Veeam ONE
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4989
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all Veeam ONE installations.
      owner: IT Operations
      due: 48h
      evidence: Source identifies Veeam ONE as the affected product.
  hunt_leads:
    - lead: Monitor for unexpected process execution originating from the Veeam ONE service account or local user context.
      data_needed:
        - Endpoint process creation logs
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: Source states local attackers can exploit vulnerabilities for arbitrary code execution.
  mitigation_plan:
    - priority: short_term
      action: Apply security patches released by Veeam as soon as they become available.
      owner: IT Operations
      addresses: Veeam ONE vulnerabilities
      evidence: Standard remediation for disclosed software vulnerabilities.
---

## Overview

The German Federal Office for Information Security (BSI) reports multiple vulnerabilities in Veeam ONE. A local attacker can exploit these issues to execute arbitrary code, bypass security controls, manipulate files, access unauthorized information, or escalate privileges.

## Recommendation

Monitor official Veeam security advisories for patches and remediation guidance. Inventory all instances of Veeam ONE within your environment to facilitate rapid deployment once updates become available.
