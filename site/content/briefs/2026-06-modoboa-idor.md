---
brief_id: brief-2026-06-modoboa-idor
event_id: brief-2026-06-modoboa-idor
revision: 1
activity_at: "2026-06-29T18:22:25Z"
title: 'Modoboa: Incomplete CVE-2026-56780 authorization bypass in API viewsets (CVE-2026-56780)'
slug: 2026-06-modoboa-idor
description: Modoboa versions prior to 2.12.0 contain an authorization bypass vulnerability stemming from an incomplete fix for CVE-2026-56780, allowing authenticated domain administrators to perform cross-tenant enumeration, unauthorized password resets, and privilege modifications.
date: "2026-06-29T18:22:25Z"
lastmod: "2027-01-02T16:13:55Z"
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
  validation_status: Verified against oss-security advisory and CNA metadata.
cpes:
  - cpe:2.3:a:modoboa:modoboa:*:*:*:*:*:*:*:*
tags:
  - idor
  - api-vulnerability
  - account-takeover
  - privilege-escalation
  - webserver
  - authorization-bypass
  - modoboa
  - api-security
  - cve-2026-56780
vendors:
  - Modoboa
products:
  - Modoboa
product_versions:
  - product: Modoboa
    range: < 2.12.0
  - product: Modoboa
    range: < 2.9.0
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: Attackers with domain admin privileges can bypass object-level access controls to reset superadmin passwords and achieve full account takeover.
    confidence_band: high
  - tactic_id: TA0003
    tactic_name: Persistence
    technique_id: T1098
    technique_name: Account Manipulation
    subtechnique_id: T1098.001
    subtechnique_name: Additional Cloud Credentials
    evidence: Attackers with domain admin privileges can bypass object-level access controls to reset superadmin passwords and achieve full account takeover.
    confidence_band: high
cves:
  - id: CVE-2026-56780
    cvss: 7.5
    kev_status: "false"
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2026-56780
  - https://github.com/modoboa/modoboa/commit/a1878c4920a6e47c3217c6ff1ed4a8753c202661
  - https://github.com/modoboa/modoboa/pull/4038
  - https://www.vulncheck.com/advisories/modoboa-insecure-direct-object-reference-in-account-password-change-api
  - https://seclists.org/oss-sec/2026/q4/1403
  - https://cveawg.mitre.org/api/cve/CVE-2026-56780
  - https://github.com/modoboa/modoboa/releases/tag/2.12.0
  - https://github.com/modoboa/modoboa/pull/4340
  - https://github.com/modoboa/modoboa/commit/9ff8d7368ff7
action_plan:
  priority: elevated
  owners:
    - IT Operations
    - Detection Engineering
  immediate_actions:
    - action: Upgrade Modoboa to version 2.12.0 or later.
      owner: IT Operations
      due: 48h
      evidence: 'Upstream fixed all four defects in PR #4340, shipped in Modoboa 2.12.0.'
  hunt_leads:
    - lead: Audit API access logs for anomalous cross-tenant account checks, password resets, or administrative deletions performed by domain administrator accounts.
      data_needed:
        - Modoboa API access logs
        - Web server request logs for /api/v1/ and /api/v2/ endpoints
      priority: medium
      confidence: high
      disposition: hunt_now
      evidence: Certain sibling API endpoints in modoboa/admin/api/v1/viewsets.py and modoboa/admin/api/v2/viewsets.py remained unscoped after CVE-2026-56780.
  mitigation_plan:
    - priority: immediate
      action: Upgrade Modoboa to version 2.12.0 or later
      owner: IT Operations
      addresses: CVE-2026-56780
      evidence: Upgrade to Modoboa >= 2.12.0
updates:
  - at: "2027-01-02T16:13:55Z"
    level: L1
    summary: added coverage for Modoboa (< 2.12.0)
    sources:
      - oss-security
    source_urls:
      - https://seclists.org/oss-sec/2026/q4/1403
---

## Overview

Modoboa versions prior to 2.12.0 contain an authorization bypass vulnerability due to an incomplete fix for CVE-2026-56780. While commit a1878c4920a6 updated AccountViewSet.password to use queryset scoping, verification through version 2.11.1 identified sibling API endpoints in modoboa/admin/api/v1/viewsets.py and modoboa/admin/api/v2/viewsets.py that continued to perform global ORM queries without proper tenant and role restrictions.

Upstream addressed these issues in PR #4340 (commit 9ff8d7368ff7), released in Modoboa 2.12.0. The identified defects include:
1. Global ORM lookup in AccountViewSet.reset_password, allowing domain admins to trigger SMS password reset overwrites against superadmin or cross-tenant accounts.
2. Cross-tenant enumeration in AccountViewSet.exists via global user queries.
3. Omitted custom POST actions in v2.DomainViewSet.get_permissions (delete, add_administrator, remove_administrator), which fell back to broader model permissions.
4. Missing get_permissions override on v2.AccountViewSet delete actions, evaluating core.add_user rather than CanDeleteUser.

## Impact

Authenticated users holding domain administrator privileges can bypass object-level access controls, enumerate users across tenants, perform unauthorized password resets, and execute sensitive deletion and administrator modification actions.

## Recommendation

Upgrade Modoboa to version 2.12.0 or later to incorporate the fixes from PR #4340 and commit 9ff8d7368ff7.
