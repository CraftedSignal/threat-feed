---
brief_id: brief-2026-12-03-coolify-vulnerabilities
event_id: brief-2026-12-03-coolify-vulnerabilities
revision: 1
activity_at: "2026-12-03T13:54:00Z"
title: 'Coolify: Multiple vulnerabilities'
slug: 2026-12-coolify-vulnerabilities
description: Coolify contains multiple vulnerabilities that an attacker can exploit to bypass security controls, disclose information, and perform account takeover.
date: "2026-12-03T13:54:00Z"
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
qa_status:
  verdict: pass
  validation_status: Content represents a summary of the BSI alert.
vendors:
  - Coolify
products:
  - Coolify
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4983
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all internal Coolify installations.
      owner: IT Operations
      due: 24h
      evidence: BSI advisory regarding multiple vulnerabilities.
  hunt_leads:
    - lead: Identify unauthorized account creation or password reset activity within Coolify.
      data_needed:
        - Coolify application access logs
        - Authentication audit logs
      priority: high
      confidence: medium
      disposition: hunt_now
      evidence: Source states vulnerability allows for account takeover.
  mitigation_plan:
    - priority: short_term
      action: Apply software updates for Coolify as soon as released by the vendor.
      owner: IT Operations
      addresses: Multiple vulnerabilities in Coolify
      evidence: General remediation for software vulnerabilities.
---

## Overview

The BSI has reported multiple vulnerabilities in Coolify that may allow a remote attacker to bypass security measures, obtain sensitive information, and hijack user accounts. No specific CVE identifiers or technical details on the exploitation mechanism have been released at this time.

## Recommendation

- Monitor the official Coolify documentation and security advisories for patches.
- Audit all administrative and user account activity within the Coolify dashboard for unauthorized changes or suspicious access patterns.
- Restrict access to the Coolify management interface to trusted networks only.
