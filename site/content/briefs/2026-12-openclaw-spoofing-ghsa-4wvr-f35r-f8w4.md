---
brief_id: brief-2026-12-23-openclaw-spoofing-ghsa-4wvr-f35r-f8w4
event_id: brief-2026-12-23-openclaw-spoofing-ghsa-4wvr-f35r-f8w4
revision: 1
activity_at: "2026-12-23T00:18:11Z"
title: 'OpenClaw: message.action requester identity spoofing (CVE-2026-100579)'
slug: 2026-12-openclaw-spoofing-ghsa-4wvr-f35r-f8w4
description: The OpenClaw npm package contains a vulnerability that allows write-scoped callers to spoof requester identities in identity-bearing Gateway deployments, leading to unauthorized channel action execution.
date: "2026-12-23T00:18:11Z"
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
cpes:
  - cpe:2.3:a:openclaw:openclaw:*:*:*:*:*:*:*:*
vendors:
  - OpenClaw
products:
  - OpenClaw
product_versions:
  - product: OpenClaw
    range: < 2026.7.1
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: In identity-bearing Gateway deployments, a write-scoped caller can supply another sender's identifier to the channel authorization checks and invoke a channel action under that spoofed requester identity, reaching operations the channel adapter would have denied to the real caller.
    confidence_band: high
cves:
  - id: CVE-2026-100579
    cvss: 7.6
    epss: 0.00228
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-4wvr-f35r-f8w4
  - https://cveawg.mitre.org/api/cve/CVE-2026-100579
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify instances where 'message.action' requests contain a discrepancy between the authenticated session identity and the 'sender identifier' field within the request payload in identity-bearing Gateway deployments.
      technique_id: T1068
      data_needed:
        - OpenClaw Gateway application logs
        - message.action request audit logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: In identity-bearing Gateway deployments, a write-scoped caller can supply another sender's identifier to the channel authorization checks and invoke a channel action under that spoofed requester identity, reaching operations the channel adapter would have denied to the real caller.
  mitigation_plan:
    - priority: immediate
      action: Upgrade OpenClaw npm package to version 2026.7.1 or later.
      addresses: CVE-2026-100579
      evidence: The issue is fixed in 2026.7.1
    - priority: short_term
      action: Restrict message.action access to administrators and disable sensitive channel actions that rely on requester identity.
      addresses: CVE-2026-100579
      evidence: as a workaround, restrict message.action to administrators and disable sensitive channel actions that rely on requester identity.
  gaps:
    - No known Sigma rules available for this application-specific logic flaw.
---

## Overview

OpenClaw versions prior to 2026.7.1 are vulnerable to a requester identity spoofing issue within the `message.action` component. In identity-bearing Gateway deployments that honor caller identity and restricted operator scopes, a write-scoped user can supply an arbitrary sender identifier to channel authorization checks. This allows the caller to invoke actions under a spoofed identity, bypassing security controls that would otherwise restrict the real caller.

This vulnerability does not affect shared-secret token or password-based callers, as they are considered fully trusted operators under the OpenClaw security model.

## Impact

An attacker with write-scope access can perform unauthorized actions within the affected channel. The specific level of impact is dependent on the enabled channel, the specific action being invoked, and the permissions associated with the spoofed target account.

## Recommendation

- Upgrade to OpenClaw 2026.7.1 or later immediately.
- As a temporary mitigation, restrict access to `message.action` to administrator accounts only.
- Disable sensitive channel actions that rely on requester identity until the patch is applied.
