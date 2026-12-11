---
brief_id: brief-2026-12-03-coolify-vulnerabilities
event_id: brief-2026-12-03-coolify-vulnerabilities
revision: 2
activity_at: "2026-12-09T02:21:14Z"
revision_history:
  - revision: 2
    at: "2026-12-09T02:21:14Z"
    checksum: sha256:df923105aaf6bdb4d64fb1492563f33345d6da797e10fe40e47272402afe1d7e
    summary: added CVE-2026-48738
    changed_fields:
      - cpes
      - cve_verification
      - cves
      - lastmod
      - references
      - updates
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-48738
title: 'Coolify: Multiple vulnerabilities'
slug: 2026-12-coolify-vulnerabilities
description: Coolify contains multiple vulnerabilities that an attacker can exploit to bypass security controls, disclose information, and perform account takeover.
date: "2026-12-03T13:54:00Z"
lastmod: "2026-12-09T02:20:02Z"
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
cpes:
  - cpe:2.3:a:coolify:coolify:*:*:*:*:*:*:*:*
vendors:
  - Coolify
products:
  - Coolify
cve_verification:
  CVE-2026-48738:
    status: verified
    source: nvd
    checked_at: 2026-12-09T02:20:02.2365756Z
cves:
  - id: CVE-2026-48738
    cvss: 8.5
    kev_status: "false"
references:
  - https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-4983
  - https://nvd.nist.gov/vuln/detail/CVE-2026-48738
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
updates:
  - at: "2026-12-09T02:20:02Z"
    level: L2
    summary: added CVE-2026-48738
    sources:
      - nvd
    source_urls:
      - https://nvd.nist.gov/vuln/detail/CVE-2026-48738
---

## Overview

The BSI has reported multiple vulnerabilities in Coolify that may allow a remote attacker to bypass security measures, obtain sensitive information, and hijack user accounts. No specific CVE identifiers or technical details on the exploitation mechanism have been released at this time.

## Recommendation

- Monitor the official Coolify documentation and security advisories for patches.
- Audit all administrative and user account activity within the Coolify dashboard for unauthorized changes or suspicious access patterns.
- Restrict access to the Coolify management interface to trusted networks only.
