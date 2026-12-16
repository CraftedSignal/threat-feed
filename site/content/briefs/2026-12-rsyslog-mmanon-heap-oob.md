---
brief_id: brief-2026-12-16-rsyslog-mmanon-heap-oob
event_id: brief-2026-12-16-rsyslog-mmanon-heap-oob
revision: 1
activity_at: "2026-12-16T14:22:59Z"
title: 'rsyslog: mmanon/pmdb2diag heap out-of-bounds read/write'
slug: 2026-12-rsyslog-mmanon-heap-oob
description: The rsyslog IP address anonymization module (mmanon) is susceptible to heap out-of-bounds read and write operations if the MSG offset remains unset during processing.
date: "2026-12-16T14:22:59Z"
type: advisory
types:
  - advisory
severities:
  - medium
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "1"
  rating: B1
  likelihood: roughly even chance
qa_status:
  verdict: pass
  validation_status: Awaiting vendor release of patched versions
vendors:
  - rsyslog
products:
  - rsyslog
references:
  - https://seclists.org/oss-sec/2026/q4/1151
  - https://github.com/rsyslog/rsyslog/security/advisories/GHSA-5ffx-w6g8-6wqj
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all rsyslog deployments to determine if mmanon or pmdb2diag modules are enabled
      owner: IT Operations
      due: 48h
      evidence: Source advisory identifies these specific modules as vulnerable
  mitigation_plan:
    - priority: medium_term
      action: Upgrade to the patched rsyslog release once available or disable mmanon/pmdb2diag if not required
      owner: IT Operations
      addresses: GHSA-5ffx-w6g8-6wqj
      evidence: Advisory specifies these modules as the source of the heap out-of-bounds vulnerability
---

## Overview

The rsyslog IP address anonymization module (mmanon) and the pmdb2diag module contain a vulnerability that leads to heap out-of-bounds read and write operations. The issue is triggered when the message (MSG) offset remains unset during the log message parsing process. This vulnerability is documented as GHSA-5ffx-w6g8-6wqj.

## Impact

This vulnerability may lead to memory corruption or potential information disclosure depending on how the malformed or unexpected log data is processed by the affected modules.

## Recommendation

Inventory systems running rsyslog to identify active use of the 'mmanon' or 'pmdb2diag' modules. Monitor official rsyslog security advisories for the release of a patched version. Until a patch is applied, consider disabling these specific modules if they are not critical to logging operations.
