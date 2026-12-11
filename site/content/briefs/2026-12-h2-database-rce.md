---
brief_id: brief-2026-12-10-h2-database-rce
event_id: brief-2026-12-10-h2-database-rce
revision: 1
activity_at: "2026-12-10T12:33:49Z"
title: 'H2 Database: Remote authenticated code execution'
slug: 2026-12-h2-database-rce
description: A vulnerability in the H2 database engine allows a remote, authenticated attacker to achieve arbitrary code execution.
date: "2026-12-10T12:33:49Z"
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
  validation_status: No atomic mapping available.
vendors:
  - H2 Database
products:
  - H2
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2022-0098
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Monitor database logs for anomalous command execution, unexpected binary execution, or modifications to configuration files that could facilitate code injection.
      data_needed:
        - Database application logs
        - Audit logs
        - Process execution logs from the host running H2
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: An authenticated attacker can exploit the vulnerability to execute arbitrary code.
  mitigation_plan:
    - priority: immediate
      action: Audit and restrict network access to H2 database instances to verified internal systems.
      evidence: The vulnerability requires remote authentication.
---

## Overview

The German Federal Office for Information Security (BSI) reports a vulnerability in the H2 database engine that enables an authenticated remote attacker to execute arbitrary code. The vulnerability requires the attacker to have existing authentication to the target system.

## Recommendation

- Identify and audit all instances of H2 database software within the environment.
- Implement strict access controls to limit database authentication to authorized users and systems only.
- Monitor database administrative activity and configuration changes for unauthorized modifications or unexpected execution patterns.
- Refer to official vendor updates for patch availability and application instructions.
