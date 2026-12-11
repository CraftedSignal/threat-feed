---
brief_id: brief-2026-12-03-saltstack-vulnerabilities
event_id: brief-2026-12-03-saltstack-vulnerabilities
revision: 2
activity_at: "2026-12-03T22:43:36Z"
revision_history:
  - revision: 2
    at: "2026-12-03T22:43:36Z"
    checksum: sha256:cf0922cd7e1f018388251b0f1ab5a7520bfd495c2e7176e633070788af524139
    summary: added CVE-2026-47806
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-47806
title: 'SaltStack Salt: Multiple vulnerabilities'
slug: 2026-12-saltstack-vulnerabilities
description: Multiple vulnerabilities in SaltStack Salt may allow attackers to manipulate files, perform denial of service attacks, disclose sensitive information, bypass security controls, and execute arbitrary code.
date: "2026-12-03T13:55:54Z"
lastmod: "2026-12-03T22:43:11Z"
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
  verdict: pass_with_fixes
  validation_status: Awaiting specific version information and CVE mapping.
cpes:
  - cpe:2.3:a:saltstack:salt:*:*:*:*:*:*:*:*
vendors:
  - SaltStack
products:
  - Salt
cve_verification:
  CVE-2026-47806:
    status: verified
    source: nvd
    checked_at: 2026-12-03T09:55:06.770146344Z
cves:
  - id: CVE-2026-47806
    cvss: 7.5
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4932
  - https://nvd.nist.gov/vuln/detail/CVE-2026-47806
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - SOC
  immediate_actions:
    - action: Inventory all instances of SaltStack Salt in the environment.
      owner: IT Operations
      due: 48h
      evidence: Source identifies multiple vulnerabilities affecting SaltStack Salt.
  enrichment_needed:
    - item: Affected version range and CVE identifiers
      owner: CTI
      reason: The source lacks version-specific impact data, preventing targeted patching.
      evidence: Source provides a generic advisory without version scoping.
  hunt_leads:
    - lead: Identify unusual process execution or unauthorized file modifications originating from the Salt master or minion services.
      data_needed:
        - Endpoint process creation logs
        - File integrity monitoring logs
      priority: medium
      confidence: low
      disposition: convert_to_detection
      evidence: Source warns of arbitrary code execution and file manipulation.
updates:
  - at: "2026-12-03T22:43:11Z"
    level: L2
    summary: added CVE-2026-47806
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-47806
---

## Overview

The BSI has published a security advisory regarding multiple vulnerabilities in SaltStack Salt. These vulnerabilities may allow a remote attacker to manipulate files, perform a denial of service attack, disclose information, bypass security controls, and execute arbitrary code.

## Recommendation

Monitor official SaltStack security advisories for patches or remediation guidance. Perform an inventory of all systems running SaltStack Salt and evaluate the exposure of the management interface. Ensure that systems are running the latest version of Salt and restrict access to the Salt master service to authorized networks only.
