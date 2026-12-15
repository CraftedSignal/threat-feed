---
brief_id: brief-2026-12-12-snipe-it-fmcs-isolation-bypass-ghsa-8hq6-r8cw-gqwh
event_id: brief-2026-12-12-snipe-it-fmcs-isolation-bypass-ghsa-8hq6-r8cw-gqwh
revision: 1
activity_at: "2026-12-12T01:07:45Z"
title: 'Snipe-IT: FMCS tenant isolation bypass (CVE-2026-130175)'
slug: 2026-12-snipe-it-fmcs-isolation-bypass-ghsa-8hq6-r8cw-gqwh
description: Snipe-IT versions 8.7.0 through 8.7.x contain an authorization regression that allows users without company memberships to bypass tenant isolation checks in Full Multi-Company Support (FMCS) deployments.
date: "2026-12-12T01:07:45Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment: {}
cpes:
  - cpe:2.3:a:grokability:snipe-it:*:*:*:*:*:*:*:*
vendors:
  - grokability
products:
  - snipe-it
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: An authorization regression introduced in v8.7.0 allows any active user with no company membership to pass the canonical FMCS instance-authorization gate Company::isCurrentUserHasAccess() for targets belonging to any other company.
cves:
  - id: CVE-2026-130175
    cvss: 8.5
    epss: 0.00878
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-8hq6-r8cw-gqwh
  - https://cveawg.mitre.org/api/cve/CVE-2026-130175
action_plan:
  hunt_leads:
    - lead: Identify successful cross-company actions by users lacking company pivot associations. Search application logs for DELETE or POST requests to /reports/unaccepted_assets/ endpoints where the executing user has no assigned company membership (company_id/pivot is null/empty) and the accessed asset belongs to a different company ID.
      technique_id: T1068
      data_needed:
        - web_server_access_logs
        - application_logs
        - database_audit_logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: An authorization regression introduced in v8.7.0 allows any active user with no company membership to pass the canonical FMCS instance-authorization gate Company::isCurrentUserHasAccess() for targets belonging to any other company.
---

## Overview
Snipe-IT versions 8.7.0 through 8.7.x (fixed in 8.8.0) contain an authorization bypass vulnerability (CVE-2026-130175) affecting strict Full Multi-Company Support (FMCS) deployments where `null_company_is_floater` is set to false. The issue stems from a logic regression in `Company::isCurrentUserHasAccess()`, which incorrectly authorizes users lacking company associations to interact with resources belonging to other companies.

## Attack Chain
An authenticated user with routine granular permissions (e.g., `assets.view`, `assets.edit`, `reports.view`) but no company membership can invoke authorized actions normally reserved for specific company-scoped users. The vulnerability impacts:
- `DELETE /reports/unaccepted_assets/{id}/delete`: Allows soft-deletion of another company's pending checkout acceptances.
- `POST /reports/unaccepted_assets/sent_reminder`: Allows triggering reminder emails for another company's users.

## Impact
Unauthorized actors can destroy pending checkout acceptances and trigger reminder emails across tenant boundaries. Because list scoping remains enforced, the target resources do not appear in the attacker's user interface, rendering the abuse potentially invisible during normal operations.

## Recommendation
Upgrade to Snipe-IT version 8.8.0 or later to resolve the authorization regression.
