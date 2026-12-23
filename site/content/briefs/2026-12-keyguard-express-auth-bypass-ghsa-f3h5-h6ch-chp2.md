---
brief_id: brief-2026-12-23-keyguard-express-auth-bypass-ghsa-f3h5-h6ch-chp2
event_id: brief-2026-12-23-keyguard-express-auth-bypass-ghsa-f3h5-h6ch-chp2
revision: 1
activity_at: "2026-12-23T00:18:41Z"
title: Tyrmoga KeyGuard Express cross-tenant authorization bypass (CVE-2026-81874)
slug: 2026-12-keyguard-express-auth-bypass-ghsa-f3h5-h6ch-chp2
description: The KeyGuard Express middleware fails to validate organizational ownership during API requests, allowing org_admin users to access or modify resources belonging to other tenants.
date: "2026-12-23T00:18:41Z"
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
cpes:
  - cpe:2.3:a:tyrmoga:keyguard_express:*:*:*:*:*:*:*:*
vendors:
  - Tyrmoga
products:
  - keyguard-express
product_versions:
  - product: keyguard-express
    range: < 0.4.0
mitre_ttps:
  - tactic_id: TA0004
    tactic_name: Privilege Escalation
    technique_id: T1068
    technique_name: Exploitation for Privilege Escalation
    evidence: A holder of any valid org_admin token scoped to one organization could rotate or revoke API keys belonging to other organizations through POST /keys/:keyId/rotate and DELETE /keys/:keyId.
cves:
  - id: CVE-2026-81874
    epss: 0.00701
    kev_status: "false"
references:
  - https://github.com/advisories/GHSA-f3h5-h6ch-chp2
  - https://cveawg.mitre.org/api/cve/CVE-2026-81874
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Identify API requests to organization-scoped endpoints where the authenticated organization ID differs from the resource ID in the request path.
      data_needed:
        - Webserver access logs
        - API gateway logs
        - Application audit logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: The requireOrgAccess middleware only checked that an org_admin token had an organization assigned. It did not check that the organization owned the targeted resource.
  mitigation_plan:
    - priority: immediate
      action: Upgrade keyguard-express to 0.4.0 or later.
      owner: Application Security Engineering
      evidence: This issue is fixed in version 0.4.0.
---

## Overview
KeyGuard Express, an Express.js middleware providing API key authentication and rate limiting, contains an authorization bypass vulnerability (CVE-2026-81874). The requireOrgAccess middleware validates that an org_admin token has an organization assigned but fails to confirm that the organization owns the targeted resource. This allows any valid org_admin token holder to perform unauthorized operations against other organizations.

## Impact
An attacker possessing a valid org_admin token for one organization can perform the following unauthorized actions against other organizations:
- Rotate API keys via POST /keys/:keyId/rotate
- Revoke API keys via DELETE /keys/:keyId
- View or modify route rate limits via GET or PUT /orgs/:orgId/route-limits

## Recommendation
- Upgrade the keyguard-express npm package to version 0.4.0 or later to include the fixed middleware logic.
- Perform an audit of organizational API key rotations and rate limit modifications to identify potential unauthorized activity occurring prior to the patch.
- Review logs for requests to /orgs/:orgId/route-limits or /keys/:keyId where the target organization ID does not match the organization associated with the authenticated token.
