---
brief_id: brief-2026-12-09-terragrunt-vulnerabilities
event_id: brief-2026-12-09-terragrunt-vulnerabilities
revision: 1
activity_at: "2026-12-09T15:54:36Z"
title: 'Gruntwork Terragrunt: Multiple vulnerabilities'
slug: 2026-12-terragrunt-vulnerabilities
description: Multiple vulnerabilities in Gruntwork Terragrunt allow for security control bypass, information disclosure, or arbitrary code execution under the privileges of the user.
date: "2026-12-09T15:54:36Z"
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
  likelihood: likely
qa_status:
  verdict: pass
  validation_status: No atomic mapping available; awaiting vendor patch details.
vendors:
  - Gruntwork
products:
  - Terragrunt
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5112
action_plan:
  priority: elevated
  owners:
    - Infrastructure Security Team
    - DevOps Engineering
  immediate_actions:
    - action: Inventory all deployments and workstations utilizing Gruntwork Terragrunt.
      due: "2026-12-16"
  hunt_leads:
    - lead: Monitor for unexpected child process execution or unusual system calls originating from the Terragrunt process space.
      data_needed:
        - process_creation
        - EDR telemetry
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: An attacker can exploit multiple vulnerabilities in Gruntwork Terragrunt to execute arbitrary code with user privileges.
  mitigation_plan:
    - priority: short_term
      action: Restrict Terragrunt execution environments to minimize impact of potential code execution.
      evidence: Potential for arbitrary code execution with user-level privileges.
---

## Overview

Gruntwork Terragrunt is affected by multiple vulnerabilities. Successful exploitation may allow an attacker to bypass security controls, disclose sensitive information, or execute arbitrary code with user-level privileges.

## Recommendation

Identify all instances of Gruntwork Terragrunt within the environment. Monitor official vendor channels for patched versions and apply updates as soon as they become available. Given the potential for arbitrary code execution, audit system execution logs for suspicious child processes initiated by Terragrunt.
