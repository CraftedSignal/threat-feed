---
brief_id: brief-2026-11-26-jetbrains-youtrack-vulnerabilities
event_id: brief-2026-11-26-jetbrains-youtrack-vulnerabilities
revision: 1
activity_at: "2026-11-26T21:23:39Z"
title: 'JetBrains YouTrack: Multiple vulnerabilities'
slug: 2026-11-jetbrains-youtrack-vulnerabilities
description: Multiple vulnerabilities in JetBrains YouTrack allow a remote, authenticated attacker to escalate privileges, disclose sensitive information, manipulate files, or bypass security controls.
date: "2026-11-26T21:23:39Z"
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
vendors:
  - JetBrains
products:
  - YouTrack
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4690
action_plan:
  priority: elevated
  owners:
    - IT Operations
  immediate_actions:
    - action: Inventory all internal and cloud-hosted JetBrains YouTrack instances.
      owner: IT Operations
      due: 24h
      evidence: Source identifies multiple vulnerabilities in the product.
    - action: Consult the JetBrains security advisory site for the specific fixed versions corresponding to WID-SEC-2026-4690.
      owner: IT Operations
      due: 48h
      evidence: Source provides BSI advisory link.
  enrichment_needed:
    - item: Specific affected versions and CVE identifiers.
      owner: CTI
      reason: The provided BSI notice lacks specific version numbers and CVEs required for targeted vulnerability management.
      evidence: Source content does not contain version or CVE details.
---

## Overview

JetBrains YouTrack is affected by multiple vulnerabilities that can be exploited by a remote, authenticated attacker. Successful exploitation may lead to privilege escalation, information disclosure, file manipulation, or the bypass of security measures.

## Impact

Exploitation of these vulnerabilities compromises the integrity and confidentiality of the affected YouTrack instance.

## Recommendation

Review the official security advisory from BSI (WID-SEC-2026-4690) to identify the specific versions affected within your environment and apply the necessary patches provided by JetBrains.
