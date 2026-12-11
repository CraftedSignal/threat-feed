---
brief_id: brief-2026-12-01-go-eventlog-dos-ghsa-q8r2-h7c5-29vp
event_id: brief-2026-12-01-go-eventlog-dos-ghsa-q8r2-h7c5-29vp
revision: 1
activity_at: "2026-12-01T09:43:08Z"
title: 'Google go-eventlog: Denial of service in UntrustedType function'
slug: 2026-12-go-eventlog-dos-ghsa-q8r2-h7c5-29vp
description: The github.com/google/go-eventlog library contains a vulnerability where the UntrustedType function allows unverified event type headers, leading to potential denial of service through recursion or application panics.
date: "2026-12-01T09:43:08Z"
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
vendors:
  - Google
products:
  - go-eventlog
product_versions:
  - product: go-eventlog
    range: < 0.0.3-0.20261001001437-1991f15bc4b0
references:
  - https://github.com/advisories/GHSA-q8r2-h7c5-29vp
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Monitor application logs for unexpected crashes, panics, or recursive function call stack overflows associated with services consuming TCG event logs.
      priority: medium
      confidence: medium
      disposition: hunt_now
      evidence: The listed fix addresses an attacker-controlled unknown event type causing recursion or panic and denial of service.
  mitigation_plan:
    - priority: immediate
      action: Update github.com/google/go-eventlog to version 0.0.3-0.20261001001437-1991f15bc4b0 or later.
      evidence: 'Affected Packages: go/github.com/google/go-eventlog (vulnerable: < 0.0.3-0.20261001001437-1991f15bc4b0)'
---

## Overview

In github.com/google/go-eventlog/tcg, the Event structure exposes an UntrustedType function which retrieves the raw event type header from a TCG event log. The library fails to verify that the event data matches its digest, allowing an attacker to provide a modified event type field. Callers that rely on the output of UntrustedType for dispatching logic after ParseAndReplay are susceptible to recursion or application panics, resulting in a denial of service.

## Impact

An attacker can trigger a denial of service condition by supplying a crafted event log containing an unknown or modified event type header, causing the consuming application to panic or enter an uncontrolled recursive state.

## Recommendation

Update the go-eventlog library to version 0.0.3-0.20261001001437-1991f15bc4b0 or later to ensure proper handling of event type headers and mitigation of the recursion/panic risk.
