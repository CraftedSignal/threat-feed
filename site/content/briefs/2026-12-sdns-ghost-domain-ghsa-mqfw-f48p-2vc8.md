---
brief_id: brief-2026-12-11-sdns-ghost-domain-ghsa-mqfw-f48p-2vc8
event_id: brief-2026-12-11-sdns-ghost-domain-ghsa-mqfw-f48p-2vc8
revision: 2
activity_at: "2026-12-11T19:06:17Z"
revision_history:
  - revision: 2
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:a8e15f7a26bdd32b06ed65f37cd864eccee23d661c8875a3e5b266d5ef9c0168
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: 'sdns: Ghost-domain attack with prefetch after parent delegation withdrawal (CVE-2026-85997)'
slug: 2026-12-sdns-ghost-domain-ghsa-mqfw-f48p-2vc8
description: The sdns recursive DNS resolver fails to re-validate delegation status from parent zones during cache prefetch, allowing potential namespace inconsistency after a delegation has been withdrawn.
date: "2026-12-11T19:06:17Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:semihalev:sdns:*:*:*:*:*:*:*:*
vendors:
  - semihalev
products:
  - sdns
product_versions:
  - product: sdns
    range: < 1.7.3
affected_os:
  - linux
cves:
  - id: CVE-2026-85997
    epss: 0.01133
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-mqfw-f48p-2vc8
  - https://cveawg.mitre.org/api/cve/CVE-2026-85997
action_plan:
  priority: elevated
  mitigation_plan:
    - priority: immediate
      action: Upgrade sdns to version 1.7.3 or later
      evidence: This issue is fixed in version 1.7.3.
  gaps:
    - No specific Sigma rule for DNS resolver logic errors of this type is available; monitoring should focus on version inventory.
---

## Overview

sdns versions prior to 1.7.3 are vulnerable to a ghost-domain attack when the cache prefetch feature is enabled. A recursive resolver may refresh cached nameserver (NS) records directly from a former child authoritative server after the parent zone has withdrawn that delegation. The resolver does not re-verify the delegation status through the parent, leading it to continue returning positive answers for records that the parent zone has marked as NXDOMAIN. This behavior was confirmed using a synthetic lab environment with DNSSEC validation and QNAME minimization disabled.

## Impact

The vulnerability allows for namespace inconsistency where the resolver provides authoritative answers for domains that are no longer delegated by the parent. This can result in the resolution of entries within a withdrawn zone, potentially bypassing parent-level configuration or security controls for that namespace.

## Recommendation

Upgrade sdns to version 1.7.3 or later to remediate this issue.
