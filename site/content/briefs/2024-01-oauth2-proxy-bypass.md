---
brief_id: brief-2024-01-02-oauth2-proxy-bypass
event_id: brief-2024-01-02-oauth2-proxy-bypass
revision: 3
activity_at: "2026-12-21T19:05:51Z"
revision_history:
  - revision: 2
    at: "2026-12-21T19:05:51Z"
    checksum: sha256:6a78a85a5809d10d06d9488042581b91d42b65af43f87e3fb8e7367fc1fdcf75
    summary: Updated action_plan, affected_products, affected_vendors, content, lastmod, priority, priority_score, priority_signals, references, rules, summary
    changed_fields:
      - action_plan
      - affected_products
      - affected_vendors
      - content
      - lastmod
      - priority
      - priority_score
      - priority_signals
      - references
      - rules
      - summary
  - revision: 3
    at: "2026-12-21T22:53:12Z"
    checksum: sha256:afd87aec98d704931248c7cb8e0cec9d5b9a84a846b0e095d71833c72ee4d50a
    summary: Refreshed derived CVE risk data
    changed_fields:
      - cves
      - priority
      - priority_score
      - priority_signals
    maintenance: true
title: OAuth2 Proxy Authentication Bypass via X-Forwarded-Uri Spoofing
slug: 2024-01-oauth2-proxy-bypass
description: OAuth2 Proxy authentication can be bypassed in affected reverse-proxy and skip-auth configurations. Remediation requires both the patched release and correctly configured trusted proxy boundaries.
date: "2024-01-02T12:00:00Z"
lastmod: "2026-12-21T19:05:18Z"
type: advisory
types:
  - advisory
severities:
  - critical
exploitation_evidence:
  status: unknown
tags:
  - oauth2-proxy
  - authentication-bypass
  - CVE-2026-40575
  - reverse-proxy
vendors:
  - oauth2-proxy
products:
  - OAuth2 Proxy
product_versions:
  - product: OAuth2 Proxy
    range: '>= 7.5.0, < 7.15.2'
mitre_ttps:
  - tactic_id: TA0001
    tactic_name: Initial Access
    technique_id: T1190
    technique_name: Exploit Public-Facing Application
cves:
  - id: CVE-2026-40575
    cvss: 9.1
    epss: 0.00548
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-40575
  - https://www.cve.org/CVERecord?id=CVE-2026-40575
  - https://github.com/oauth2-proxy/oauth2-proxy/security/advisories/GHSA-7x63-xv5r-3p2x
action_plan:
  hunt_leads:
    - lead: Where request auditing explicitly captures both the actual URI and forwarded URI, manually investigate inconsistent values reaching OAuth2 Proxy from untrusted sources. Confirm deployed trust and skip-auth configuration before attribution; this is a triage lead, not a CVE-specific detector.
      technique_id: T1190
      data_needed:
        - Reverse-proxy request audit records with actual URI and forwarded URI, if collected
        - Deployed OAuth2 Proxy trust and skip-auth configuration
      disposition: close_gap_first
      evidence: The vendor advisory describes authentication checks trusting a client-supplied forwarded URI under reverse-proxy and skip-auth configurations.
---

## Overview

CVE-2026-40575 affects OAuth2 Proxy versions >= 7.5.0 and < 7.15.2 when reverse-proxy mode and skip-auth rules are configured. A client-supplied forwarded URI may be trusted during authentication checks, allowing access to protected routes without a valid session.

## Impact

The supported impact is unauthorized access to protected application routes. Resulting access depends on the protected application; the cited advisory does not establish a separate privilege-escalation or service-disruption exploit.

## Source chronology

The pinned vendor GHSA metadata records publication at 2026-04-15T19:21:06Z. This correction retains the historical publication timestamp and corrects the configuration and response guidance against that advisory.

## Recommendation

Upgrade to a release containing the 7.15.2 fix and configure trusted proxy IPs or CIDRs explicitly. The vendor warns that leaving --trusted-proxy-ip unset continues to trust all source IPs for compatibility. At the trusted reverse proxy, strip client-provided X-Forwarded-Uri and replace it with the actual request URI; prevent direct untrusted access to OAuth2 Proxy and remove or narrow unnecessary skip-auth rules. Verify the deployed version, effective trusted-proxy settings and ingress header handling together. An upgrade alone is insufficient.
