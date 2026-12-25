---
brief_id: brief-2026-12-18-pretalx-stored-xss-ghsa-5948-5q78-cvg6
event_id: brief-2026-12-18-pretalx-stored-xss-ghsa-5948-5q78-cvg6
revision: 1
activity_at: "2026-12-18T21:16:49Z"
title: 'pretalx: Stored cross-site scripting in organiser backend'
slug: 2026-12-pretalx-stored-xss-ghsa-5948-5q78-cvg6
description: Multiple stored cross-site scripting issues in the pretalx organiser backend allow unprivileged submitters and team members to execute JavaScript in the browser of other users viewing the backend.
date: "2026-12-18T21:16:49Z"
type: advisory
types:
  - advisory
severities:
  - high
exploitation_evidence:
  status: unknown
source_assessment:
  reliability: B
  credibility: "2"
  rating: B2
  likelihood: roughly even chance
cpes:
  - cpe:2.3:a:pretalx:pretalx:*:*:*:*:*:*:*:*
vendors:
  - pretalx
products:
  - pretalx
mitre_ttps:
  - tactic_id: TA0002
    tactic_name: Execution
    technique_id: T1059
    technique_name: Command and Scripting Interpreter
    evidence: Several stored cross-site scripting (XSS) issues let one pretalx user execute JavaScript in the browser of another user viewing the organiser backend.
  - tactic_id: TA0005
    tactic_name: Defense Evasion
    technique_id: T1562
    technique_name: Impair Defenses
    evidence: The application's script-src 'self' Content Security Policy was bypassed because submitters can also upload files (via the CfP Resources field) that ended up served from the same origin with an executable content type.
references:
  - https://github.com/advisories/GHSA-5948-5q78-cvg6
action_plan:
  priority: elevated
  hunt_leads:
    - lead: Search access logs and application audit logs for HTTP GET requests originating from backend interfaces triggered by 'data-hx-get' or 'data-hx-trigger' attributes within proposal metadata, indicating potential execution of injected JavaScript.
      technique_id: T1059
      data_needed:
        - web_server_access_logs
        - application_audit_logs
      priority: high
      confidence: high
      disposition: hunt_now
      evidence: Several stored cross-site scripting (XSS) issues let one pretalx user execute JavaScript in the browser of another user viewing the organiser backend.
    - lead: Analyze file upload records and content-type headers for resources uploaded via the 'CfP Resources' field; look for files served from the pretalx origin that possess executable content types capable of bypassing 'script-src' CSP restrictions.
      technique_id: T1562
      data_needed:
        - application_file_upload_logs
        - web_server_response_headers
      priority: high
      confidence: medium
      disposition: convert_to_detection
      evidence: The application's script-src 'self' Content Security Policy was bypassed because submitters can also upload files (via the CfP Resources field) that ended up served from the same origin with an executable content type.
  mitigation_plan:
    - priority: immediate
      action: Upgrade pretalx to version 2026.2.0 or later.
      evidence: These vulnerabilities are patched in v2026.2.0, versions before v2026.2.0 are considered vulnerable.
---

## Overview
Multiple stored cross-site scripting (XSS) issues in the pretalx organiser backend allow attackers to execute JavaScript in the browser of users viewing that backend. These issues are categorized by attacker privilege:

### Class A: Submitter to Organiser
Proposal submitters (unprivileged, self-registered speakers) can store HTML in a proposal that executes JavaScript in the browser of an organiser or reviewer. This occurs via:
- **DOMPurify bypass:** The organiser-side Markdown preview used an insecure DOMPurify configuration, allowing `data-hx-get` or `data-hx-trigger` attributes (used by htmx) to persist, which causes the application to fetch and render attacker-chosen URLs.
- **CSP bypass via uploads:** The "Resources" field allowed uploads of files with executable content types that are served from the pretalx origin, bypassing the `script-src 'self'` Content Security Policy when referenced via `<script>` tags.

### Class B: Organiser to Organiser
These issues require the attacker to already hold organiser or team access:
- **Unsanitised CfP field help text:** Custom help text is rendered without sanitisation.
- **Unescaped organiser email address:** The organiser email address is interpolated into a `mailto:` link in CfP settings without escaping.

## Impact
Successful exploitation allows an attacker to execute arbitrary JavaScript in the browser of an authenticated organiser, potentially leading to session compromise.

## Recommendation
Upgrade to pretalx version 2026.2.0 or later.
