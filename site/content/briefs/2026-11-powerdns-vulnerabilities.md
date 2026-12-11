---
brief_id: brief-2026-11-30-powerdns-vulnerabilities
event_id: brief-2026-11-30-powerdns-vulnerabilities
revision: 1
activity_at: "2026-11-30T18:37:22Z"
title: 'PowerDNS: Multiple vulnerabilities in dnsdist'
slug: 2026-11-powerdns-vulnerabilities
description: PowerDNS dnsdist is subject to multiple vulnerabilities that may allow attackers to manipulate data, perform denial-of-service, present falsified information, or bypass security controls.
date: "2026-11-30T18:37:22Z"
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
  likelihood: likely
qa_status:
  verdict: pass_with_fixes
  validation_status: Awaiting specific version information from the vendor to determine actionable remediation.
vendors:
  - PowerDNS
products:
  - dnsdist
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4824
action_plan:
  priority: elevated
  owners:
    - IT Operations
  enrichment_needed:
    - item: CVE identifiers and affected version numbers
      owner: CTI
      reason: The source identifies the vulnerability but omits specific version ranges and CVE references required to prioritize patching.
      evidence: Source text states vulnerabilities exist but does not provide CVEs or specific versions.
  mitigation_plan:
    - priority: short_term
      action: Monitor the official PowerDNS security page for updates to dnsdist.
      owner: IT Operations
      addresses: dnsdist
      evidence: Source identifies multiple vulnerabilities in dnsdist requiring remediation.
---

## Overview

The BSI (German Federal Office for Information Security) has reported multiple vulnerabilities in PowerDNS dnsdist. These vulnerabilities may allow an attacker to manipulate data, conduct denial-of-service (DoS) attacks, present false information, or bypass existing security controls.

## Recommendation

- Audit all deployments of dnsdist for the affected functionality.
- Review BSI security advisory WID-SEC-2026-4824 for specific version update requirements as they are released.
- Monitor dnsdist process health and query logs for unusual traffic patterns or service disruptions until patches are applied.
