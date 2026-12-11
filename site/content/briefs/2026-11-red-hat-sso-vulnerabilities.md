---
brief_id: brief-2026-11-30-red-hat-sso-vulnerabilities
event_id: brief-2026-11-30-red-hat-sso-vulnerabilities
revision: 1
activity_at: "2026-11-30T18:33:55Z"
title: 'Red Hat Single Sign On: Multiple vulnerabilities'
slug: 2026-11-red-hat-sso-vulnerabilities
description: Red Hat Single Sign On is affected by multiple vulnerabilities allowing remote, anonymous attackers to perform Denial of Service attacks, conduct information disclosure, or bypass security controls.
date: "2026-11-30T18:33:55Z"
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
  validation_status: Awaiting vendor patch details.
vendors:
  - Red Hat
products:
  - Single Sign On
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2023-1193
action_plan:
  priority: enrich_before_decision
  owners:
    - IT Operations
    - CTI
  enrichment_needed:
    - item: CVE Identifiers
      owner: CTI
      reason: The source advisory lacks CVE identifiers required to track specific patches and exploit vectors.
      evidence: Source only lists vulnerability classes without CVEs.
  mitigation_plan:
    - priority: short_term
      action: Monitor the Red Hat security portal for updates on this advisory.
      owner: IT Operations
      addresses: Red Hat Single Sign On
      evidence: Source advisory identifies Red Hat Single Sign On as the affected product.
---

## Overview

The BSI has published a security advisory regarding multiple vulnerabilities in Red Hat Single Sign On. An unauthenticated remote attacker can exploit these flaws to trigger Denial of Service conditions, access sensitive information, or bypass established security controls. Specific CVEs and affected version details remain undisclosed in the current notice.

## Recommendation

- Identify all instances of Red Hat Single Sign On within the organization and ensure they are tracked in the vulnerability management system.
- Review the Red Hat Product Security portal for forthcoming patches and advisory updates regarding these vulnerabilities.
- Monitor authentication and session logs for anomalous access patterns or unexpected service interruptions associated with the SSO platform.
